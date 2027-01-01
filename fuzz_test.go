package redact_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Jeckerson/redact"
)

// Masking what is masked already must change nothing, and no input may break the text.
func FuzzString(f *testing.F) {
	for _, tc := range corpus {
		f.Add(tc.in)
		f.Add(tc.want)
	}
	r := redact.New()
	f.Fuzz(func(t *testing.T, s string) {
		once := r.String(s)
		if twice := r.String(once); twice != once {
			t.Errorf("a second pass changes the text\n   in %q\n once %q\ntwice %q", s, once, twice)
		}
		if utf8.ValidString(s) && !utf8.ValidString(once) {
			t.Errorf("String(%q) = %q, which is not valid UTF-8", s, once)
		}
	})
}

// The result is valid JSON for a valid document, and nil for everything else.
func FuzzJSON(f *testing.F) {
	for _, tc := range corpus {
		doc, _ := json.Marshal(map[string]any{"text": tc.in, tc.in: []string{tc.in}})
		f.Add(string(doc))
	}
	f.Add("{\"password\":\"hunter2\",\"e\":\"token='a\nb'\"}")
	f.Add(`{"password":{"a":[1,"b",{"c":null}]}} {}`)
	r := redact.New()
	f.Fuzz(func(t *testing.T, s string) {
		got := r.JSON(json.RawMessage(s))
		if valid := json.Valid([]byte(s)); valid != (got != nil) {
			t.Errorf("valid is %v, and JSON(%q) = %q", valid, s, got)
		}
		if got != nil && !json.Valid(got) {
			t.Errorf("JSON(%q) = %q, which is not valid", s, got)
		}
	})
}

var plainValue = regexp.MustCompile(`^[A-Za-z0-9!#$%*+./:=?@^_|~-]{8,64}$`)

// Whatever stands around it, the value behind the name of a secret does not come out.
func FuzzAValueNeverComesOut(f *testing.F) {
	f.Add("hunter2hunter2", "err: ", " next")
	f.Add("a:b@c/d=e", "x=", "&y=2")
	f.Add("Bearer12", `{"n":1,`, "}")
	f.Add("4111111111111111", "postgres://a:b@c ", "@d")
	r := redact.New()
	f.Fuzz(func(t *testing.T, value, before, after string) {
		// The value has to be told from the text around it.
		// Nor is a row of stars or dots a secret.
		if !plainValue.MatchString(value) || strings.Trim(value, "*.") == "" || strings.Contains(before+after+"«[REDACTED:secret]»password", value) {
			t.Skip()
		}
		for _, form := range []string{
			"password=" + value + " ", "token: " + value + " ", `"db_password": "` + value + `" `, `{\"apiToken\":\"` + value + `\"} `, "<secret>" + value + "</secret>",
			"`password=" + value + "` ", "password=${USER}" + value + " ", "token: {{ user }}" + value + " ", "Authorization: Bearer {{user}}" + value + " ",
		} {
			// A name needs a boundary in front of it, or it is another name.
			if got := r.String(before + " " + form + after); strings.Contains(got, value) {
				t.Errorf("%q comes out of %q: %q", value, before+" "+form+after, got)
			}
		}
	})
}

// It starts with a letter, because digits behind the colon can be a port.
var urlPassword = regexp.MustCompile(`^[A-Za-z][!-~]{7,40}$`)

// Programs print the URL they were given, with a password that nobody encoded.
func FuzzAPasswordInAURLNeverComesOut(f *testing.F) {
	for _, password := range []string{"hunter2hunter2", "hunt<er2>x", `hunt"er2x`, `hunt\"er2x`, "hunt'er/2?#x", "hu:nt@er2x", `h\nunter2`} {
		f.Add(password, "err: ", " next")
	}
	r := redact.New()
	f.Fuzz(func(t *testing.T, password, before, after string) {
		if !urlPassword.MatchString(password) || strings.Contains(before+after+"«[REDACTED:url]»", password) {
			t.Skip()
		}
		in := before + " postgres://app:" + password + "@db:5432/shop " + after
		if got := r.String(in); strings.Contains(got, password) {
			t.Errorf("%q comes out of %q: %q", password, in, got)
		}
	})
}
