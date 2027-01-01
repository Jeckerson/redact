package redact

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// maskNamed masks the value in "name=value", in all the forms that turns up in:
// shell, YAML, headers, connection strings, query strings, struct dumps, XML, and
// JSON that is itself inside a string.
//
// It looks for the separator and reads the name before it and the value after it by
// hand. A regular expression cannot do this well. It would have to list the names,
// and it takes the "err: password=x" in a log line for a value of "err".
func (r *Redactor) maskNamed(s string) string {
	var out strings.Builder
	done := 0 // s[:done] is already in out
	// plain is the end of the last run of characters that was not opaque. What starts
	// further on in the same run is not opaque either, so it need not be read again.
	plain := 0
	for i := 0; i < len(s); {
		next := strings.IndexAny(s[i:], "=:>")
		if next < 0 {
			break
		}
		at := i + next
		i = at + 1
		if strings.HasPrefix(s[at:], "::") {
			i++ // ApiToken::parse, and the token::text of SQL
			continue
		}

		var name string
		var start int
		tag := s[at] == '>'
		if tag {
			name = tagBefore(s, at)
		} else {
			name, start = nameBefore(s, at)
		}
		if name == "" || !tag && isUserOfURL(s, start, name, at) {
			continue
		}
		meaning := r.senseOf(name)
		if meaning.label == "" && !tag && behindEscape(s, start+1) {
			meaning = r.senseOf(name[1:]) // \npass=x, where the n is not a part of the name
		}
		if meaning.label == "" {
			continue
		}

		var v value
		switch {
		case meaning.onlyOpaque:
			v.start = afterQuote(s, at+1)
			if v.start < plain {
				continue
			}
			v.end = opaqueEnd(s, v.start)
			if !opaque(s[v.start:v.end]) {
				plain = v.end
				continue
			}
		case tag:
			v = tagValue(s, at+1)
		default:
			v = valueAfter(s, start, name, at)
		}
		if text := s[v.start:v.end]; isLiteral(text) || isReference(text) {
			continue
		}
		label := meaning.label
		if v.label != "" {
			label = v.label
		}
		out.WriteString(s[done:v.start])
		out.WriteString(marker(label))
		done, i = v.end, v.end
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

// isUserOfURL reports whether a name is the user or the host in a URL. A password behind it,
// as in https://token:x@host, belongs to maskURLs.
func isUserOfURL(s string, start int, name string, at int) bool {
	return s[at] == ':' && strings.HasSuffix(s[:start], "://") &&
		strings.IndexByte(name, ' ') < 0 && at+1 < len(s) && !isBlank(s[at+1])
}

// nameBefore reads the name that ends before the separator at s[at], and where it
// starts. It passes over what can stand between the two: blanks, a closing quote
// with its backslashes, and the bracket of config['password'].
func nameBefore(s string, at int) (name string, start int) {
	end := at
	for end > 0 && isBlank(s[end-1]) {
		end--
	}
	if end > 0 && s[end-1] == ']' {
		end--
	}
	if end > 0 && isQuote(s[end-1]) {
		end--
		for end > 0 && s[end-1] == '\\' {
			end--
		}
	}
	start = end
	for start > 0 && isNameByte(s[start-1]) {
		start--
	}
	if start == end {
		return "", start
	}
	// "API key: x" is written with spaces.
	for words := 1; words < 4 && start > 1 && s[start-1] == ' ' && isNameByte(s[start-2]); words++ {
		start--
		for start > 0 && isNameByte(s[start-1]) {
			start--
		}
	}
	return s[start:end], start
}

// isNameByte also takes the bytes of letters that are not ASCII, for the names that
// WithKeys adds.
func isNameByte(c byte) bool {
	return isWordByte(c) || c == '_' || c == '-' || c == '.' || c >= utf8.RuneSelf
}

// tagBefore reads the name of the XML element whose opening tag ends at s[at], without
// its namespace and attributes. It is empty when the ">" is something else.
func tagBefore(s string, at int) string {
	from := max(0, at-maxTag)
	open := strings.LastIndexByte(s[from:at], '<')
	if open < 0 {
		return ""
	}
	tag := s[from+open+1 : at]
	if strings.HasSuffix(tag, "/") {
		return "" // <password/> has no value
	}
	if n := strings.IndexAny(tag, " \t\r\n"); n >= 0 {
		tag = tag[:n]
	}
	if n := strings.LastIndexByte(tag, ':'); n >= 0 {
		tag = tag[n+1:]
	}
	if strings.ContainsFunc(tag, func(r rune) bool { return r < utf8.RuneSelf && !isNameByte(byte(r)) }) {
		return "" // </password>, <!-- and a "<" that has nothing to do with it
	}
	return tag
}

// These limit how far a loop looks for something that may not be there. Without them, a
// text made for it would send the loop to its end again and again.
const (
	maxTag       = 1 << 10
	maxBracket   = 1 << 12
	maxCookie    = 1 << 8
	maxURL       = 1 << 11
	maxReference = 1 << 7
)

// value is where a value is, without its quotes. The label is set when the text
// around it says more than the name does.
type value struct {
	start, end int
	label      string
}

// valueAfter finds the value behind the separator at s[at].
func valueAfter(s string, nameStart int, name string, at int) value {
	s = s[:codeSpanEnd(s, nameStart, name, at)]
	i := at + 1
	// "=>", ":=" and "==".
	for i < len(s) && i < at+3 && strings.IndexByte("=:>", s[i]) >= 0 {
		i++
	}
	for i < len(s) && isBlank(s[i]) {
		i++
	}

	if endsIn(name, "cookie", false) {
		// A header, and not a remark about a cookie, has "name=value" at its start.
		first := s[i:min(len(s), i+maxCookie)]
		if n := strings.IndexAny(first, "=\r\n"); n < 0 || first[n] != '=' {
			return value{start: i, end: i}
		}
		return value{start: i, end: headerEnd(s, nameStart, i)}
	}
	if start, end, ok := quoted(s, i); ok {
		return value{start: start, end: end}
	}
	if end := referenceEnd(s, i); end > i {
		return value{start: i, end: end}
	}
	if i < len(s) && (s[i] == '{' || s[i] == '[') {
		end := bracketEnd(s, i)
		if more := bareEnd(s, end); strings.Trim(s[end:more], ")]}") != "" {
			end = more
		}
		return value{start: i, end: end}
	}

	end := bareEnd(s, i)
	scheme := s[i:end]
	if end == len(s) || !isBlank(s[end]) || !isScheme(scheme) {
		return value{start: i, end: end}
	}
	// "Authorization: Bearer x": the scheme stays, and what follows is the secret.
	i = end
	for i < len(s) && isBlank(s[i]) {
		i++
	}
	v := value{start: i, end: bareEnd(s, i)}
	if end := referenceEnd(s, i); end > i {
		v.end = end
	}
	switch {
	case strings.EqualFold(scheme, "bearer"):
		v.label = "bearer"
	case strings.EqualFold(scheme, "basic"):
		v.label = "basic"
	case strings.IndexByte(s[v.start:v.end], '=') >= 0:
		// Digest, AWS4-HMAC-SHA256 and OAuth have a list of parameters.
		v.end = headerEnd(s, nameStart, i)
	}
	return v
}

// codeSpanEnd finds the backtick that closes the code span of a Markdown text in which
// both the name and its value are, as in `password=x`. It is the end of s when there is no
// such span.
func codeSpanEnd(s string, nameStart int, name string, at int) int {
	if nameStart == 0 || s[nameStart-1] != '`' || s[nameStart+len(name)] == '`' {
		return len(s)
	}
	n := strings.IndexAny(s[at:], "`\r\n")
	if n < 0 || s[at+n] != '`' || strings.Trim(s[at:at+n], "=:> \t") == "" {
		return len(s) // the last is `password: `, where the backtick opens the value
	}
	return at + n
}

// afterQuote passes over blanks and an opening quote.
func afterQuote(s string, i int) int {
	for i < len(s) && isBlank(s[i]) {
		i++
	}
	for i < len(s) && s[i] == '\\' {
		i++
	}
	if i < len(s) && isQuote(s[i]) {
		i++
	}
	return i
}

// opaqueEnd finds the end of the characters that can be a part of an opaque value.
func opaqueEnd(s string, i int) int {
	for i < len(s) && isOpaqueByte(s[i]) {
		i++
	}
	return i
}

// isScheme reports whether a word is an authentication scheme, which a token
// follows.
func isScheme(word string) bool {
	for _, scheme := range []string{
		"bearer", "basic", "token", "digest", "apikey", "api-key", "oauth", "dpop",
		"negotiate", "ntlm", "hawk", "sharedkey", "genie-key", "aws4-hmac-sha256",
	} {
		if strings.EqualFold(word, scheme) {
			return true
		}
	}
	return false
}

// bareEnd finds the end of a value without quotes. Closing brackets at the end are
// those of the text around it: (token=x), {Password:x}.
func bareEnd(s string, i int) int {
	end := i
	for end < len(s) && strings.IndexByte(" \t\r\n\v\f,;&\"'", s[end]) < 0 {
		end++
	}
	// The backslash in {\"text\":\"token=x\"} belongs to the quote behind it.
	if end < len(s) && isQuote(s[end]) {
		for end > i && s[end-1] == '\\' {
			end--
		}
	}
	if inner := strings.TrimRight(s[i:end], ")]}"); inner != "" {
		return i + len(inner)
	}
	return end
}

// quoted finds what is between the quotes that start at s[i]. Inside a string that is
// itself JSON the quotes have backslashes, and only a quote with no more of them than
// the first one had closes the value. Without a closing quote the value ends with the
// line.
func quoted(s string, i int) (start, end int, ok bool) {
	q := i
	for q < len(s) && s[q] == '\\' {
		q++
	}
	if q == len(s) || !isQuote(s[q]) {
		return 0, 0, false
	}
	quote, depth := s[q], q-i
	start = q + 1
	backslashes := 0
	for end = start; end < len(s); end++ {
		switch {
		case s[end] == '\\':
			backslashes++
			continue
		case s[end] == quote && closes(backslashes, depth):
			return start, end - min(backslashes, depth), true
		}
		backslashes = 0
	}
	return start, lineEnd(s, start), true
}

// bracketEnd finds the end of the object or list that starts at s[i], or the end of the
// line when nothing closes it. All of it is behind the name of a secret.
func bracketEnd(s string, i int) int {
	near := s[:min(len(s), i+maxBracket)]
	depth, before := 0, byte(0) // before is the last character that is not a blank
	for end := i; end < len(near); end++ {
		c := near[end]
		switch c {
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth == 0 {
				return end + 1
			}
		case '"', '\'', '\\':
			// A bracket inside quotes does not count. Quotes stand where a value starts,
			// which tells them from the apostrophe in "it's".
			if strings.IndexByte("{[:,", before) < 0 {
				break
			}
			if _, stop, ok := quoted(near, end); ok {
				for stop < len(near) && near[stop] == '\\' {
					stop++
				}
				end = stop
			}
		}
		if !isBlank(c) {
			before = c
		}
	}
	return lineEnd(s, i)
}

// closes reports whether a quote behind this many backslashes ends a value whose
// first quote had depth of them.
func closes(backslashes, depth int) bool {
	if depth == 0 {
		return backslashes%2 == 0 // "\\" is a backslash, and not an escaped quote
	}
	return backslashes <= depth
}

// headerEnd finds the end of a header's value: the end of the line, or the quote that
// closes the whole header, as in curl -H 'Cookie: a=b'.
func headerEnd(s string, nameStart, i int) int {
	end := lineEnd(s, i)
	if nameStart > 0 && isQuote(s[nameStart-1]) {
		if n := strings.IndexByte(s[i:end], s[nameStart-1]); n >= 0 {
			end = i + n
			for end > i && s[end-1] == '\\' {
				end--
			}
		}
	}
	return end
}

func lineEnd(s string, i int) int {
	if n := strings.IndexAny(s[i:], "\r\n"); n >= 0 {
		return i + n
	}
	return len(s)
}

// tagValue finds the text of an XML element.
func tagValue(s string, i int) value {
	const cdata, cdataEnd = "<![CDATA[", "]]>"
	if strings.HasPrefix(s[i:], cdata) {
		if n := strings.Index(s[i:], cdataEnd); n >= 0 {
			return value{start: i, end: i + n + len(cdataEnd)}
		}
		return value{start: i, end: len(s)}
	}
	if n := strings.IndexByte(s[i:], '<'); n >= 0 && strings.HasPrefix(s[i+n:], "</") {
		return value{start: i, end: i + n}
	}
	// Nothing closes it. The text was cut off, or this is the <password> of a manual, which
	// stands for one and has no value behind it.
	if i == len(s) || strings.IndexByte(" \t\r\n\"'`<>@:;,./\\|)]}*", s[i]) >= 0 {
		return value{start: i, end: i}
	}
	end := i
	for end < len(s) && strings.IndexByte(" \t\r\n<", s[end]) < 0 {
		end++
	}
	return value{start: i, end: end}
}

// referenceEnd finds the end of the ${{ secrets.NAME }}, {{ name }} or ${NAME} that starts
// at s[i]. It is i when there is none, or when it is only the start of the value.
func referenceEnd(s string, i int) int {
	near := s[i:min(len(s), i+maxReference)]
	closing := "}"
	if strings.HasPrefix(near, "{{") || strings.HasPrefix(near, "${{") {
		closing = "}}"
	} else if !strings.HasPrefix(near, "${") {
		return i
	}
	n := strings.Index(near, closing)
	if n < 0 {
		return i
	}
	end := i + n + len(closing)
	if !isReference(s[i:end]) || strings.Trim(s[end:bareEnd(s, end)], ")]}") != "" {
		return i
	}
	return end
}

// isReference reports whether a value says where a secret is, and not what it is: a
// template or a variable in braces, or the field or method of an object, as in
// $config->password.
//
// $NAME and <name> are not here. Passwords start with a dollar sign, and people put angle
// brackets around the real one.
func isReference(s string) bool {
	if object, field, ok := strings.Cut(s, "->"); ok {
		return strings.HasPrefix(object, "$") && isPath(object[1:]) &&
			!strings.ContainsFunc(field, func(r rune) bool { return !isPathRune(r) && !strings.ContainsRune("->()[]$", r) })
	}
	for _, form := range [][2]string{{"${{", "}}"}, {"{{", "}}"}, {"${", "}"}} {
		if inner, ok := strings.CutPrefix(s, form[0]); ok {
			inner, ok = strings.CutSuffix(inner, form[1])
			return ok && isPath(inner)
		}
	}
	return false
}

// isPath reports whether s is a name such as secrets.API_TOKEN. What looks random is not.
func isPath(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !isDigit(s[0]) && !opaque(s) && strings.Trim(s, "._-") != "" &&
		!strings.ContainsFunc(s, func(r rune) bool { return !isPathRune(r) })
}

func isPathRune(r rune) bool {
	return r < utf8.RuneSelf && (isWordByte(byte(r)) || r == '_' || r == '.' || r == '-')
}

// isLiteral reports whether a value is empty, only says whether there is one, or is
// hidden already. Masking it would hide that a password is missing, which is worth knowing.
func isLiteral(s string) bool {
	switch s {
	case "null", "nil", "<nil>", "none", "None", "undefined", "true", "false", "True", "False":
		return true
	}
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("*.…•", r) }) == ""
}
