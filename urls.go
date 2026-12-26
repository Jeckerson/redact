package redact

import "strings"

// maskURLs masks the password in scheme://user:password@host. The user stays: it
// says which login failed, and that is what the line was written for.
//
// A password with a slash in it makes the URL invalid. That is when a program prints
// the whole of it in an error, so those are looked for as well.
func maskURLs(s string) string {
	var out strings.Builder
	done := 0
	for i := 0; i < len(s); {
		next := strings.Index(s[i:], "://")
		if next < 0 {
			break
		}
		start := i + next + len("://")
		i = start
		if start == len("://") || !isWordByte(s[start-len("://")-1]) {
			continue // no scheme
		}
		end := start
		for end < min(len(s), start+maxURL) && strings.IndexByte(" \t\r\n\v\f", s[end]) < 0 {
			end++
		}
		rest := s[start:end]
		from, to, ok := userinfoPassword(rest[:urlEnd(rest)])
		if !ok {
			continue
		}
		out.WriteString(s[done : start+from])
		out.WriteString(marker("url"))
		done, i = start+to, start+to
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

// urlEnd finds where the text around the URL goes on. rest is what follows "://", up to
// the next blank.
//
// That is at a quote or an angle bracket, or at the \n of a text that is itself inside a
// string. But people put those into passwords too, and programs print the URL as it was
// given to them. So behind "user:", with no "@" yet, they belong to the password.
func urlEnd(rest string) int {
	authority := rest
	if n := strings.IndexAny(rest, "/?#"); n >= 0 {
		authority = rest[:n]
	}
	colon := indexColon(authority)
	for i := range len(rest) {
		c, next := rest[i], i+1 // next is where the text behind the end starts
		escape := c == '\\' && behindEscape(rest, min(len(rest), i+2))
		switch {
		case escape && i < colon:
			continue // CORP\nick
		case escape, c == '<', c == '>', isQuote(c):
		case c == '\\' && next < len(rest) && isQuote(rest[next]):
			next++
		default:
			continue
		}
		if i < colon || colon < 0 || rest[0] == '[' {
			return i
		}
		password := rest[colon+1 : i]
		if strings.IndexByte(password, '@') >= 0 {
			return i
		}
		if !isPort(password) {
			return len(rest)
		}
		// What we have is "host:", "host:80" or "host:80/path", or a password that goes on
		// with this character.
		switch {
		case escape, c == '<', c == '>':
			if password == "" && next < len(rest) && rest[next] != '/' {
				return len(rest)
			}
		case strings.IndexByte(password, '/') < 0 && next < len(rest) && strings.IndexByte(",;:)]}>+&|.\\\"'`", rest[next]) < 0:
			return len(rest)
		}
		return i
	}
	return len(rest)
}

// isPort reports whether what follows "host:" is a port, with or without a path.
func isPort(s string) bool {
	s = strings.TrimLeft(s, "0123456789")
	return s == "" || s[0] == '/'
}

// userinfoPassword finds the password in what follows "://".
func userinfoPassword(rest string) (from, to int, ok bool) {
	authority := rest
	if n := strings.IndexAny(rest, "/?#"); n >= 0 {
		authority = rest[:n]
	}
	colon := indexColon(authority)
	if colon < 0 {
		return 0, 0, false
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		return colon + 1, at, colon+1 < at
	}

	// No user in front of the host. What follows the colon is a port, or the first part of
	// a password with a slash in it.
	if rest[0] == '[' || isPort(rest[colon+1:]) {
		return 0, 0, false
	}
	path := rest
	if n := strings.IndexByte(rest, '?'); n >= 0 && strings.IndexByte(rest[:n], '@') >= 0 {
		path = rest[:n]
	}
	at := strings.LastIndexByte(path, '@')
	return colon + 1, at, colon+1 < at
}

// indexColon finds the first colon that is not the one in a marker. A token in the user
// name has become «[REDACTED:github]».
func indexColon(s string) int {
	for from := 0; ; {
		n := strings.IndexByte(s[from:], ':')
		if n < 0 {
			return -1
		}
		from += n + 1
		if !strings.HasSuffix(s[:from], markerStart) {
			return from - 1
		}
	}
}

// maskDSNs masks the password in user:password@tcp(host), the form that Go's MySQL
// driver uses.
func maskDSNs(s string) string {
	for _, network := range []string{"@tcp(", "@unix("} {
		s = maskDSNsOf(s, network)
	}
	return s
}

func maskDSNsOf(s, network string) string {
	var out strings.Builder
	done, last := 0, 0 // last is where the search for the user stops
	for i := 0; i < len(s); {
		next := strings.Index(s[i:], network)
		if next < 0 {
			break
		}
		at := i + next
		i = at + len(network)
		start := at
		for start > last && !isBlank(s[start-1]) && s[start-1] != '\n' && !isQuote(s[start-1]) {
			start--
		}
		colon := indexColon(s[start:at])
		if colon < 0 { // then the quote is in the password
			for start > last && !isBlank(s[start-1]) && s[start-1] != '\n' {
				start--
			}
			colon = indexColon(s[start:at])
		}
		last = i
		if colon < 0 || start+colon+1 == at {
			continue
		}
		out.WriteString(s[done : start+colon+1])
		out.WriteString(marker("url"))
		done = at
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}
