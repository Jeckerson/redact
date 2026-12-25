package redact

import "strings"

// sense is what a name says about its value.
type sense struct {
	label string // the kind of secret, or "" when the name says nothing
	// onlyOpaque is for names that hold a secret some of the time. In a sign-in link
	// "state" is one, and everywhere else it is a word like "open". The value is
	// masked only when it looks random.
	onlyOpaque bool
}

func (s sense) secret() bool { return s.label != "" && !s.onlyOpaque }

// masks reports whether a value under this name is to be masked.
func (s sense) masks(value string) bool {
	return s.label != "" && (!s.onlyOpaque || opaque(value))
}

// secretNames are written in lower case and without separators. A name counts when
// it ends in one, so db_password, dbPassword and DBPASSWORD all do, and
// token_count does not. A bare "key" is not here: it is what issue trackers,
// databases and YAML call their keys.
var secretNames = []string{
	"password", "passwd", "passphrase", "passcode", "pwd",
	"secret", "token", "credential", "credentials", "authorization", "cookie",
	"apikey", "accesskey", "secretkey", "privatekey", "accountkey", "signingkey",
	"encryptionkey", "sessionkey", "masterkey", "authkey",
}

// senseOf decides what a name says about its value. It is the only place that does:
// text, JSON, Go values and log fields all ask here.
func (r *Redactor) senseOf(name string) sense {
	// PASSWORD_2 and token1 are numbered, not different.
	name = strings.TrimRight(name, "0123456789_-. ")
	for _, secret := range secretNames {
		if endsIn(name, secret, false) {
			return sense{label: "secret"}
		}
	}
	// "pass" is also the end of ordinary words, such as bypass and compass.
	if endsIn(name, "pass", true) {
		return sense{label: "secret"}
	}
	for _, own := range r.names {
		if endsIn(name, own, true) {
			return sense{label: "secret"}
		}
	}
	switch {
	case strings.EqualFold(name, "code"), strings.EqualFold(name, "state"):
		return sense{label: "oauth", onlyOpaque: true}
	case strings.EqualFold(name, "sig"), endsIn(name, "signature", false):
		return sense{label: "signature", onlyOpaque: true}
	}
	return sense{}
}

// endsIn reports whether name ends in word, whatever the case of name and the
// separators in it. With whole, word has to start where a word of name does.
func endsIn(name, word string, whole bool) bool {
	i, j := len(name)-1, len(word)-1
	for ; j >= 0; i-- {
		if i < 0 {
			return false
		}
		if isSeparator(name[i]) {
			continue
		}
		if lower(name[i]) != word[j] {
			return false
		}
		j--
	}
	// name[i+1] is where the match starts.
	if !whole || i < 0 || !isWordByte(name[i]) {
		return true
	}
	start := name[i+1]
	if !isUpper(start) {
		return false
	}
	// smtpPass, and the P of DBPass.
	return !isUpper(name[i]) || (i+2 < len(name) && isLower(name[i+2]))
}

// foldName brings a name to the form that endsIn compares with. Digits at the end go, as
// they do in senseOf.
func foldName(name string) string {
	var b strings.Builder
	for i := range len(name) {
		if !isSeparator(name[i]) {
			b.WriteByte(lower(name[i]))
		}
	}
	return strings.TrimRight(b.String(), "0123456789")
}

// opaque reports whether a value looks random: long, without spaces, and with both
// letters and digits.
func opaque(s string) bool {
	if len(s) < 20 {
		return false
	}
	letter, digit := false, false
	for i := range len(s) {
		if !isOpaqueByte(s[i]) {
			return false
		}
		digit = digit || isDigit(s[i])
		letter = letter || isUpper(s[i]) || isLower(s[i])
	}
	return letter && digit
}

func isOpaqueByte(c byte) bool { return isWordByte(c) || strings.IndexByte("._~%+/=-", c) >= 0 }

func isDigit(c byte) bool     { return '0' <= c && c <= '9' }
func isUpper(c byte) bool     { return 'A' <= c && c <= 'Z' }
func isLower(c byte) bool     { return 'a' <= c && c <= 'z' }
func isWordByte(c byte) bool  { return isDigit(c) || isUpper(c) || isLower(c) }
func isSeparator(c byte) bool { return c == '_' || c == '-' || c == '.' || c == ' ' }
func isBlank(c byte) bool     { return c == ' ' || c == '\t' }
func isQuote(c byte) bool     { return c == '"' || c == '\'' || c == '`' }

func lower(c byte) byte {
	if isUpper(c) {
		return c + 'a' - 'A'
	}
	return c
}
