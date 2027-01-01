// Package redact masks secrets in text, JSON, Go values and log lines, before
// they are stored or leave the machine.
//
//	r := redact.New()
//	r.String("login failed: DB_PASSWORD=hunter2")
//	// login failed: DB_PASSWORD=«[REDACTED:secret]»
//
//	log := slog.New(r.Handler(slog.NewJSONHandler(os.Stderr, nil)))
//
// # What is masked
//
//   - The value of a name that ends in a secret word: password, secret, token,
//     api_key, private_key, cookie, authorization and others, in any spelling.
//   - Passwords in URLs, in Authorization and Cookie headers, and in the codes and
//     signatures of links.
//   - Tokens that are recognised by their format: private keys, JSON Web Tokens,
//     and the keys of AWS, Anthropic, Atlassian, Azure, GitHub, GitLab, Google,
//     npm, OpenAI, Slack and Stripe.
//   - Payment card numbers, except for the last four digits.
//
// A masked value becomes «[REDACTED:label]», where the label says what kind of
// secret it was. Masking a text a second time changes nothing. A Go value that cannot
// be searched becomes «[REDACTED:unreadable]».
//
// # What is not masked
//
// The rules look for a name, a format or a place. A secret that has none of them
// is not found: "my password is hunter2" stays as it is. A text that says where a secret
// is, such as ${{ secrets.API_TOKEN }}, stays too. Names, e-mail addresses
// and phone numbers are not secrets here, and are left alone.
//
// Treat this package as a second line of defence. The first one is not to log or
// store secrets.
package redact
