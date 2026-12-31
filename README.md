# redact

A small Go library that masks secrets in text, JSON, Go values and `log/slog`
lines, before you store them or send them to somebody. It has no dependencies.

```go
r := redact.New()
r.String("login failed: DB_PASSWORD=hunter2 host=db.example.com")
// login failed: DB_PASSWORD=«[REDACTED:secret]» host=db.example.com
```

It is a second line of defence. The first one is not to log or store secrets.
Nobody plans to do that, and then an error message quotes a connection string.

## Install

```
go get github.com/Jeckerson/redact
```

It needs Go 1.26 or later.

## Use

**Logs.** Wrap the handler you have. The message and all attributes are searched,
also those from `With`, in groups, in structs and in errors:

```go
log := slog.New(redact.New().Handler(slog.NewJSONHandler(os.Stderr, nil)))
log.Info("starting", "config", cfg) // the Password field of cfg is masked
```

**Text, JSON and Go values:**

```go
r.String(text)           // text of any kind
r.Field("password", v)   // one name and its value
r.Map(details)           // a copy of a map[string]any
r.JSON(body)             // valid JSON, or nil when body is not valid JSON
```

**Names and formats of your own:**

```go
r := redact.New(
	redact.WithKeys("badge code", "contraseña"), // also BADGE_CODE and staffBadgeCode
	redact.WithPattern("employee", regexp.MustCompile(`\bEMP-[0-9]{6}\b`)),
)
```

A `Redactor` can be used by several goroutines. Create one, and keep it.

## What is masked

| Kind | Example | Label |
|---|---|---|
| The value of a secret name | `DB_PASSWORD=…`, `"accessToken": "…"`, `<password>…</password>` | `secret` |
| Headers | `Authorization: Bearer …`, `Cookie: …` | `bearer`, `basic`, `secret` |
| Passwords in URLs | `postgres://app:…@db/shop`, `app:…@tcp(db:3306)/shop` | `url` |
| Codes and signatures in links | `?code=…`, `&state=…`, `&sig=…`, when they look random | `oauth`, `signature` |
| Private keys | `-----BEGIN PRIVATE KEY-----` | `private-key` |
| JSON Web Tokens | `eyJ….eyJ….…` | `jwt` |
| Known tokens | Anthropic, Atlassian, AWS, Azure, GitHub, GitLab, Google, npm, OpenAI, Slack, Stripe | the name of the service |
| Payment cards | `4111 1111 1111 1111`, except for the last four digits | `card` |
| What cannot be searched | a channel, or a value whose `MarshalJSON` fails | `unreadable` |

A name is secret when it **ends** in one of these words, in any spelling:
password, passwd, passphrase, passcode, pwd, pass, secret, token, credential,
authorization, cookie, and api, access, secret, private, account, signing,
encryption, session, master or auth key. So `refresh_token` counts, and
`token_count` and `issue_key` do not.

Masking a text twice gives the same result as masking it once.

## What is not masked

- **A secret that nothing points to.** "My password is hunter2" stays as it is.
- **A reference in a text**, because it says where the secret is and not what it is:
  `${{ secrets.API_TOKEN }}`, `{{ token }}`, `${DB_PASSWORD}`, `$config->password`.
  `$NAME` and `<name>` are masked, because real passwords look like that too.
- **Names, e-mail addresses, phone numbers** and other personal data.
- **Secrets in a language you did not add.** The built-in names are English.
- **A URL password that starts with digits and a slash**, as in `app:12/x@db`. It
  looks like a port and a path.
- **Attribute names in logs.** They come from your code.

And sometimes it masks too much. In "reset your token: see the manual" the word
"see" is lost, because it stands where a token would. `PWD=/srv/app` is masked too,
because connection strings call their password that.

## Worth knowing

- **What cannot be read is not passed on.** `JSON` returns nil for a broken
  document, and a value that has no JSON form is replaced by a marker.
- **Structs come out in their JSON form**, as maps. With `slog.JSONHandler` the line
  has the same content as before, with the fields of a struct in alphabetical order.
- **It costs time.** A web server's log line takes 3.6 µs instead of 1.2 µs. Long
  text goes at about 1 MB per second, and at half of that when there are secrets in
  it. The time grows with the length of the text and not faster, whatever is in it.

## Similar libraries

- [masq](https://github.com/m-mizutani/masq) masks `slog` attributes by Go type,
  field name and struct tag. It is a better fit when you know where your secrets are.
- [cockroachdb/redact](https://github.com/cockroachdb/redact) marks what is
  sensitive while a message is formatted, so that it can be taken out later.

This library is for the secrets that you did not know were in the text.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for a secret
that gets through. The library is maintained in spare time and comes without a
promise of support.

## License

[Apache License 2.0](LICENSE). The names of services and card networks belong to
their owners, who have nothing to do with this project.
