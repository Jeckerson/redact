package redact_test

import (
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Jeckerson/redact"
)

// fragments are what the rules look for: names, separators, quotes, brackets, tokens and
// what is left when one of them is masked.
var fragments = []string{
	"password", "token", "API key", "code", "state", "sig", "cookie", "Authorization", "pass", "x", "user", "hunter2", "null", "true", "é",
	"=", ":", "=>", ":=", "::", ">", "<", "</", "<password>", "</password>", "<code>", "<![CDATA[", "]]>",
	`"`, `'`, "`", `\`, `\"`, `\n`, "\n", " ", " ", " ", ",", ";", "&", "?", "/", "_", "-", ".", "(", ")", "{", "}", "[", "]", `""`,
	"Bearer", "Basic", "Digest", "bearer ", "a=b", "dXNlcjpodW50ZXIy", "://", "//", "@", "@tcp(", "postgres", "app", "db:5432",
	"${{", "{{", "}}", "${", "${{ secrets.X }}", "{{x}}", "${X}", "$x->", "->", "$", "`password=", "**", "...", "…",
	"4111 1111 1111 1111", "411111111111 1111", "378282246310005", "123", "1761649100001", "«", "]»", "«[REDACTED:", "«[REDACTED:secret]»",
	"-----BEGIN ", "PRIVATE KEY-----", "-----END ", "eyJ", "sk-ant-", fakeNonce, fakeJWT, fakeGitHub, fakeGitHubApp, fakeGitLab, fakeAtlassian,
	fakeSlack, fakeSlackHook, fakeAWS, fakeAzure, fakeStripe, fakeOpenAI, fakeAnthropic, fakeGoogle, fakeNPM,
}

// The rules run one after the other, and each sees what the ones before it left. Any mix
// has to come out in a form that they all leave alone.
//
// Changing bytes at random, as FuzzString does, hardly ever makes such a mix. Here the
// fuzzer only picks the seed.
func FuzzTheRulesDoNotDisturbEachOther(f *testing.F) {
	for seed := range uint64(100) {
		f.Add(seed)
	}
	r := redact.New()
	f.Fuzz(func(t *testing.T, seed uint64) {
		random := rand.New(rand.NewPCG(seed, 0))
		for range 100 {
			var b strings.Builder
			for range 2 + random.IntN(9) {
				b.WriteString(fragments[random.IntN(len(fragments))])
			}
			once := r.String(b.String())
			if twice := r.String(once); twice != once {
				t.Fatalf("a second pass changes the text\n   in %q\n once %q\ntwice %q", b.String(), once, twice)
			}
			if !utf8.ValidString(once) {
				t.Fatalf("String(%q) = %q, which is not valid UTF-8", b.String(), once)
			}
		}
	})
}
