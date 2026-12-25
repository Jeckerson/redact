package redact

import "regexp"

const (
	markerStart = "«[REDACTED:"
	markerEnd   = "]»"
)

// marker is what stands in the place of a secret.
func marker(label string) string { return markerStart + label + markerEnd }

// Redactor masks secrets. Create one with [New]. It can be used by several
// goroutines at the same time.
type Redactor struct {
	names    []string
	patterns []shape
}

// Option adds to the rules of a [Redactor]. No option takes a rule away.
type Option func(*Redactor)

// WithKeys adds names whose value is always a secret. As with the built-in ones,
// the spelling does not matter and a longer name counts when it ends in one of
// them: "badge code" also covers badge_code, badgeCode and STAFF_BADGE_CODE. The
// built-in names are English, so this is also how to add "contraseña" or "senha".
// Letters that are not ASCII are compared as they are written.
//
// It panics when a name has no letters, because every name would end in it.
func WithKeys(names ...string) Option {
	folded := make([]string, len(names))
	for i, name := range names {
		folded[i] = foldName(name)
		if folded[i] == "" {
			panic("redact: WithKeys: a name needs a letter")
		}
	}
	return func(r *Redactor) { r.names = append(r.names, folded...) }
}

// WithPattern adds a format of your own. What re matches is masked with the label,
// or only its first group when it has one.
//
// It runs after the built-in rules, so it sees their markers. It must not match its own,
// or it masks it again when a text comes by a second time. It panics when re is nil.
func WithPattern(label string, re *regexp.Regexp) Option {
	if re == nil {
		panic("redact: WithPattern: the pattern is nil")
	}
	return func(r *Redactor) { r.patterns = append(r.patterns, shape{label: label, re: re}) }
}

// New returns a Redactor with the built-in rules and what the options add.
func New(options ...Option) *Redactor {
	r := &Redactor{}
	for _, option := range options {
		option(r)
	}
	return r
}

// maxRounds is how often the rules look at one text. Two secrets that are stuck together
// need a second look, because the rule for the second one wants to see where a word
// starts. The limit is there for a text that was made to need thousands.
const maxRounds = 4

// String returns s with the secrets in it masked.
func (r *Redactor) String(s string) string {
	for range maxRounds {
		masked := r.builtIn(s)
		if masked == s {
			break
		}
		s = masked
	}
	for _, own := range r.patterns {
		s = own.mask(s)
	}
	return s
}

// builtIn applies the built-in rules once.
//
// Their order matters. A URL comes before the names, because the colon in
// "app:password@host" looks like the one between a name and its value. The names come
// before the formats, because a name says where its value ends.
func (r *Redactor) builtIn(s string) string {
	if s == "" {
		return s
	}
	s = privateKeys.mask(s)
	s = maskURLs(s)
	s = maskDSNs(s)
	s = r.maskNamed(s)
	s = maskSchemes(s)
	for _, known := range shapes {
		s = known.mask(s)
	}
	return maskCards(s)
}

// Field returns the value to store or log under a name. When the name is that of a
// secret, all of the value is masked. Otherwise it is treated as [Redactor.String]
// does.
func (r *Redactor) Field(name, value string) string {
	return r.text(value, r.senseOf(name))
}
