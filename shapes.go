package redact

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// shape is a token that is recognised by its format alone.
type shape struct {
	label string
	re    *regexp.Regexp
}

// mask masks what the pattern matches, or its first group when it has one.
func (p shape) mask(s string) string {
	matches := p.re.FindAllStringSubmatchIndex(s, -1)
	if matches == nil {
		return s
	}
	var out strings.Builder
	done := 0
	for _, m := range matches {
		start, end := m[0], m[1]
		if len(m) > 2 {
			start, end = m[2], m[3]
		}
		if start < done || start >= end {
			continue // the group is not in this match, or there is nothing in it
		}
		out.WriteString(s[done:start])
		out.WriteString(marker(p.label))
		done = end
	}
	out.WriteString(s[done:])
	return out.String()
}

// A key that was cut off is still most of a key, so the end line may be missing.
var privateKeys = shape{"private-key", regexp.MustCompile(
	`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)}

// known is a format that must not start in the middle of a word: "task-ant-colony" is not
// a key of Anthropic. An underscore in front is fine, as in "ci_glpat-...", and so is the
// \n of a text that is itself inside a string. (\b knows neither.)
func known(label, token string) shape {
	return shape{label, regexp.MustCompile(`(?:^|[^A-Za-z0-9]|\\[nrt])(` + token + `)`)}
}

// shapes are formats that their issuers document, or that start with a prefix made to
// be searched for. A random string of the right length is not enough: this is why an
// AWS secret key is found by its name only.
var shapes = []shape{
	// GitHub first: since 2026 its app tokens are "ghs_", an id, and a JWT.
	{"github", regexp.MustCompile(`ghs_[A-Za-z0-9._-]{20,}|gh[pour]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`)},
	// eyJ is {" in base64. A signed token has three parts and an encrypted one five,
	// and some of them can be empty.
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){2,4}`)},
	known("gitlab", `gl(?:pat|ptt|dt|rt|rtr|cbt|agent|soat|imt|ft|oas)-[A-Za-z0-9_.-]{20,}`),
	known("atlassian", `AT[A-Z]{3}3xFfG[A-Z]0[A-Za-z0-9_+/=-]{20,}`),
	known("slack", `xox[a-z](?:\.xox[a-z])?-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{20,}`),
	known("google", `AIza[A-Za-z0-9_-]{35}|GOCSPX-[A-Za-z0-9_-]{20,}|ya29\.[A-Za-z0-9_-]{20,}`),
	known("stripe", `[sr]k_(?:live|test|prod)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{20,}`),
	known("anthropic", `sk-ant-[A-Za-z0-9_-]{20,}`),
	known("openai", `sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}`),
	known("npm", `npm_[A-Za-z0-9]{36,}`),
	known("azure", `[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,}`),
	known("aws", `(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b`),
}

var schemeRe = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9]|\\[nrt])(bearer|basic)[ \t]+([A-Za-z0-9._~+/=-]{8,})`)

// maskSchemes masks a token behind "Bearer" or "Basic" where there is no header name
// to go by. Both are ordinary words too, so what follows has to look like a token:
// "Bearer authentication failed" and "basic training" stay.
func maskSchemes(s string) string {
	matches := schemeRe.FindAllStringSubmatchIndex(s, -1)
	if matches == nil {
		return s
	}
	var out strings.Builder
	done := 0
	for _, m := range matches {
		label, token := strings.ToLower(s[m[2]:m[3]]), s[m[4]:m[5]]
		if label == "bearer" && isProse(token) || label == "basic" && !isUserAndPassword(token) {
			continue
		}
		out.WriteString(s[done:m[4]])
		out.WriteString(marker(label))
		done = m[5]
	}
	out.WriteString(s[done:])
	return out.String()
}

// isProse reports whether s is a word, or words joined by hyphens, slashes or dots.
func isProse(s string) bool {
	parts := strings.FieldsFunc(strings.TrimRight(s, "._~+/=-"), func(r rune) bool {
		return r == '-' || r == '/' || r == '.'
	})
	for _, part := range parts {
		if len(part) > 20 {
			return false
		}
		rest := strings.TrimLeft(part, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		if strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz") != "" {
			return false // a digit, or a capital in the middle
		}
		if rest != "" && len(part)-len(rest) > 1 {
			return false // "ABCdef"
		}
	}
	return true
}

// isUserAndPassword reports whether s is what Basic carries: "user:password" in base64,
// which may be cut off.
//
// Most words are valid base64 too, and some have a colon in what they decode to, such as
// "Operations". There it stands between bytes that are not text.
func isUserAndPassword(s string) bool {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "=."))
	if len(s)%4 == 1 {
		s = s[:len(s)-1] // one character is less than a byte
	}
	decoded, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	user, password, ok := strings.Cut(string(decoded), ":")
	return ok && isText(user) && (user != "" || isText(password))
}

func isText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
