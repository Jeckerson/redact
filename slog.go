package redact

import (
	"context"
	"log/slog"
)

// Handler returns a [slog.Handler] that masks the secrets in a line and hands the line
// to next.
//
// It covers the message, and the attributes in all the ways they reach a line: with the
// call, from With and WithGroup, in a group, and from a [slog.LogValuer]. A line without
// a secret in it says the same as without this handler, with one difference: a value
// given to [slog.Any] reaches next in its JSON form, as described at [Redactor.Map].
// A [slog.JSONHandler] writes the same content, with the fields of a struct in
// alphabetical order. A [slog.TextHandler] writes a map in the place of the struct.
//
// The names of the attributes are not searched. They come from your code.
func (r *Redactor) Handler(next slog.Handler) slog.Handler {
	return &handler{next: next, r: r}
}

type handler struct {
	next slog.Handler
	r    *Redactor
	// group is what the name of an open group says about everything in it.
	group sense
}

func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *handler) Handle(ctx context.Context, record slog.Record) error {
	out := slog.NewRecord(record.Time, record.Level, h.r.String(record.Message), record.PC)
	record.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.attr(a, h.group))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{next: h.next.WithAttrs(h.attrs(attrs, h.group)), r: h.r, group: h.group}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{next: h.next.WithGroup(name), r: h.r, group: h.under(name, h.group)}
}

// under returns what a name says about its value, given what the group around it says.
func (h *handler) under(name string, group sense) sense {
	if group.secret() {
		return group
	}
	return h.r.senseOf(name)
}

func (h *handler) attrs(attrs []slog.Attr, group sense) []slog.Attr {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = h.attr(a, group)
	}
	return out
}

func (h *handler) attr(a slog.Attr, group sense) slog.Attr {
	meaning := h.under(a.Key, group)
	// A LogValuer makes its value now. Before that there is nothing to search.
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		v = slog.StringValue(h.r.text(v.String(), meaning))
	case slog.KindGroup:
		v = slog.GroupValue(h.attrs(v.Group(), meaning)...)
	case slog.KindBool:
	default:
		v = slog.AnyValue((&walker{r: h.r}).walk(v.Any(), meaning, 0))
	}
	return slog.Attr{Key: a.Key, Value: v}
}
