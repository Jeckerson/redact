//go:build !race

// The race detector makes this about 15 times slower and has nothing to find in it.

package redact_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Jeckerson/redact"
)

// The text can come from anybody, so none may take much longer than ordinary text of its
// size. Each of these is made to send a loop over the same characters again and again.
func TestString_NoTextTakesLong(t *testing.T) {
	const size = 256 << 10
	r := redact.New()
	timeFor := func(part string) time.Duration {
		text := strings.Repeat(part, size/len(part))
		start := time.Now()
		r.String(text)
		return time.Since(start)
	}
	ordinary := timeFor("The login page answers 500 since the last deploy, at 10:15. ")
	for _, part := range []string{
		"cookie:", "cookie=", "a://", "a://b:c", "a://b:c/", "a:b@tcp(", "b@tcp(", "@unix(", "password=", "password=\"\n", "password={\n", "password=[",
		"password={\"", "password:'", "password=\\\"", "<password>", "<password", "<a>", ">", "=", ":", "a a a a=", "a.", "_", "1 ", "4111 ", "4", "eyJ",
		"eyJaaaaaaaa.", "-----BEGIN PRIVATE KEY-----", "-----BEGIN ", "Bearer ", "Basic AAAAAAAA", "Authorization: Digest ", "xoxb-", "«[REDACTED:",
		"\\n", "\\", "\"", "ghs_",
		"`password=", "`password:`", "password={{", "password={{a}}", "password={{a}} ", "password=${", "password=${a}", "password=${{ a", "password=$a->", "password=*",
		"code=", "code:", "code={", "code=[\"", "code=digest a=1 ", "state=\"a", "state=\\\"", "sig='", "<code>", "<code >", "code=a1:",
	} {
		// The clock is not exact, so it has to happen three times in a row.
		slow := 0
		for slow < 3 && timeFor(part) > 8*ordinary {
			slow++
		}
		if slow == 3 {
			t.Errorf("%q, repeated, takes more than 8 times as long as ordinary text", part)
		}
	}
}
