package redact

import "strings"

// maskCards masks payment card numbers and keeps the last four digits, so that a
// person can still tell which card was meant.
//
// A number is taken for a card when a card network uses its first digits and its
// length, and its check digit is right. The check digit alone is right for one number
// in ten, and that would mask timestamps and order numbers.
func maskCards(s string) string {
	var out strings.Builder
	done := 0
	for i := 0; i < len(s); {
		if !isDigit(s[i]) {
			i++
			continue
		}
		groups := digitGroups(s, i)
		i = groups[len(groups)-1].end
		mask := func(card []group) {
			start, end := card[0].start, card[len(card)-1].end
			out.WriteString(s[done:start])
			out.WriteString(marker("card"))
			out.WriteString(lastFour(s[start:end]))
			done = end
		}
		for len(groups) > 0 {
			at, n := findCard(s, groups)
			if n == 0 {
				break
			}
			if at > 0 && isCard(s, groups[:at]) {
				mask(groups[:at])
			}
			mask(groups[at : at+n])
			groups = groups[at+n:]
		}
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

// group is a run of digits with nothing in between.
type group struct{ start, end int }

func (g group) len() int { return g.end - g.start }

// digitGroups reads the groups that start at s[i] and are one space or hyphen apart.
func digitGroups(s string, i int) []group {
	var groups []group
	for {
		end := i
		for end < len(s) && isDigit(s[end]) {
			end++
		}
		groups = append(groups, group{i, end})
		if end+1 >= len(s) || (s[end] != ' ' && s[end] != '-') || !isDigit(s[end+1]) {
			return groups
		}
		i = end + 1
	}
}

// findCard returns where the first card number is, and how many groups it has. That is
// all of them, however they are divided, or a part that is grouped as cards are: people
// write a card next to its expiry date and other numbers.
func findCard(s string, groups []group) (at, n int) {
	if isCard(s, groups) {
		return 0, len(groups)
	}
	for at := range groups {
		for _, layout := range [][]int{{4, 4, 4, 4, 3}, {4, 4, 4, 4}, {4, 6, 5}, {4, 6, 4}} {
			if hasLayout(groups[at:], layout) && isCard(s, groups[at:at+len(layout)]) {
				return at, len(layout)
			}
		}
		if isCard(s, groups[at:at+1]) {
			return at, 1
		}
	}
	return 0, 0
}

func hasLayout(groups []group, layout []int) bool {
	if len(groups) < len(layout) {
		return false
	}
	for i, n := range layout {
		if groups[i].len() != n {
			return false
		}
	}
	return true
}

// isCard reports whether these groups are a card number together.
func isCard(s string, groups []group) bool {
	start, end := groups[0].start, groups[len(groups)-1].end
	if !standsAlone(s, start, end) {
		return false
	}
	var buf [19]byte
	n := 0
	for i := start; i < end; i++ {
		if !isDigit(s[i]) {
			continue
		}
		if n == len(buf) {
			return false
		}
		buf[n] = s[i]
		n++
	}
	digits := string(buf[:n])
	return isIssued(digits) && luhn(digits)
}

// standsAlone reports whether s[start:end] is a number of its own, and not a part of a
// word, of a decimal, or of what is left of a masked card.
func standsAlone(s string, start, end int) bool {
	if start > 0 {
		before := s[start-1]
		if isWordByte(before) && !behindEscape(s, start) || before == '_' || strings.HasSuffix(s[:start], markerEnd) {
			return false
		}
		if before == '.' && start > 1 && isDigit(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		after := s[end]
		if isWordByte(after) || after == '_' {
			return false
		}
		if after == '.' && end+1 < len(s) && isDigit(s[end+1]) {
			return false
		}
	}
	return true
}

// behindEscape reports whether s[:i] ends in \n, \r or \t, written as two characters. That
// is how a new line looks in a text that is itself inside a string.
func behindEscape(s string, i int) bool {
	return i > 1 && s[i-2] == '\\' && strings.IndexByte("nrt", s[i-1]) >= 0
}

// isIssued reports whether a card network has numbers that start like this and are
// this long.
func isIssued(digits string) bool {
	n := len(digits)
	if n < 13 {
		return false
	}
	prefix := 0
	for _, c := range digits[:4] {
		prefix = prefix*10 + int(c-'0')
	}
	switch {
	case prefix/1000 == 4: // Visa
		return n == 13 || n == 16 || n == 19
	case 5100 <= prefix && prefix <= 5599, 2221 <= prefix && prefix <= 2720: // Mastercard
		return n == 16
	case prefix/100 == 34, prefix/100 == 37: // American Express
		return n == 15
	case 3000 <= prefix && prefix <= 3059, prefix/100 == 36, prefix/100 == 38, prefix/100 == 39: // Diners Club
		return n >= 14
	case 3528 <= prefix && prefix <= 3589: // JCB
		return n >= 16
	case prefix == 6011, 6440 <= prefix && prefix <= 6599: // Discover
		return n >= 16
	case prefix/100 == 62: // UnionPay
		return n >= 16
	case prefix == 5018, prefix == 5020, prefix == 5038, prefix == 5893, prefix == 6304,
		prefix == 6759, 6761 <= prefix && prefix <= 6763: // Maestro
		return true
	}
	return false
}

// luhn reports whether the check digit of a number is right.
func luhn(digits string) bool {
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func lastFour(s string) string {
	digits := strings.Map(func(r rune) rune {
		if '0' <= r && r <= '9' {
			return r
		}
		return -1
	}, s)
	return digits[len(digits)-4:]
}
