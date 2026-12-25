package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"
)

// unreadable is the label for a value that cannot be searched.
const unreadable = "unreadable"

// maxDepth is how far into nested values the search goes. It is there for a map that
// has itself in it.
const maxDepth = 1000

// Map returns a copy of m with the secrets in it masked. m is not changed.
//
// It looks into every type. Strings, numbers, times and byte slices stay what they are
// when there is no secret in them. Everything else that is not a map[string]any or an
// []any, such as a struct or a []string, comes back in its JSON form: a map[string]any,
// an []any or a string. An error becomes its text. What has no JSON form, such as a
// channel, is replaced by a marker.
func (r *Redactor) Map(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return (&walker{r: r}).object(m, sense{}, 0)
}

// JSON returns a copy of one JSON document with the secrets in it masked. The result is
// valid JSON.
//
// It returns nil when b is empty, is not valid, or has something behind the document.
// What cannot be read cannot be searched.
func (r *Redactor) JSON(b json.RawMessage) json.RawMessage {
	v, err := decode(b)
	if err != nil {
		return nil
	}
	out, err := json.Marshal((&walker{r: r}).walk(v, sense{}, 0))
	if err != nil {
		return nil
	}
	return out
}

// decode reads one JSON document. The numbers stay as they are written: as a float64,
// an identifier of 19 digits would lose its last ones.
func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("redact: there is something behind the JSON document")
	}
	return v, nil
}

// walker goes through one value.
type walker struct {
	r *Redactor
	// lost is set when the value turned out to be too deep. From there on nothing is
	// searched, because a map that has itself in it twice has no end in either.
	lost bool
}

// walk returns v with the secrets in it masked. meaning is what the name above v says.
func (w *walker) walk(v any, meaning sense, depth int) any {
	if depth > maxDepth {
		w.lost = true
	}
	if w.lost {
		return marker(unreadable)
	}
	switch t := v.(type) {
	case nil, bool:
		return v // that a password is set, or is not, is no secret
	case string:
		return w.r.text(t, meaning)
	case map[string]any:
		return w.object(t, meaning, depth)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = w.walk(item, meaning, depth+1)
		}
		return out
	case json.Number:
		return number(v, t.String(), meaning)
	case int:
		return number(v, strconv.Itoa(t), meaning)
	case time.Time, time.Duration, int8, int16, int32, uint8, uint16, uint32: // too small for a card
		if meaning.secret() {
			return marker(meaning.label)
		}
		return v
	case int64:
		return number(v, strconv.FormatInt(t, 10), meaning)
	case uint:
		return number(v, strconv.FormatUint(uint64(t), 10), meaning)
	case uint64:
		return number(v, strconv.FormatUint(t, 10), meaning)
	case float64:
		return number(v, strconv.FormatFloat(t, 'f', -1, 64), meaning)
	case []byte:
		// Written as base64, which hides a secret from a search and from nobody else.
		if masked := w.r.text(string(t), meaning); masked != string(t) {
			return masked
		}
		return v
	case json.RawMessage:
		if meaning.secret() {
			return marker(meaning.label)
		}
		if masked := w.r.JSON(t); masked != nil {
			return masked
		}
		return marker(unreadable)
	case error:
		if text, ok := errorText(t); ok {
			return w.r.text(text, meaning)
		}
		return marker(unreadable)
	default:
		form, ok := jsonForm(v)
		if !ok {
			return marker(unreadable)
		}
		return w.walk(form, meaning, depth+1)
	}
}

func (w *walker) object(m map[string]any, meaning sense, depth int) map[string]any {
	out := make(map[string]any, len(m))
	for name, v := range m {
		inner := meaning
		if !inner.secret() {
			inner = w.r.senseOf(name)
		}
		out[w.r.String(name)] = w.walk(v, inner, depth+1)
	}
	return out
}

func (r *Redactor) text(value string, meaning sense) string {
	if value != "" && meaning.masks(value) {
		return marker(meaning.label)
	}
	return r.String(value)
}

// number returns v, or a string when v is a secret or a card number.
func number(v any, digits string, meaning sense) any {
	if meaning.secret() {
		return marker(meaning.label)
	}
	if masked := maskCards(digits); masked != digits {
		return masked
	}
	return v
}

// errorText and jsonForm run code of the caller, which can panic. Masking must not be
// what stops a program, least of all while it logs an error.

func errorText(err error) (text string, ok bool) {
	defer func() {
		if recover() != nil {
			text, ok = "", false
		}
	}()
	return err.Error(), true
}

func jsonForm(v any) (form any, ok bool) {
	defer func() {
		if recover() != nil {
			form, ok = nil, false
		}
	}()
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	form, err = decode(b)
	return form, err == nil
}
