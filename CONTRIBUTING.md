# Contributing

Bug reports and small pull requests are welcome. Open an issue before you start on
something larger, so that nobody works on a change that does not fit.

## Before you open a pull request

These are the checks that CI runs:

```
gofmt -l .
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test -race ./...
go test ./...
```

After a change to a rule, let the fuzz tests run for some minutes too. These two find
the most:

```
go test -run '^$' -fuzz FuzzTheRulesDoNotDisturbEachOther -fuzztime 5m .
go test -run '^$' -fuzz FuzzAPasswordInAURLNeverComesOut -fuzztime 5m .
```

## Changing a rule

`corpus_test.go` is the specification: exact input, exact output. A change needs an
entry that fails without it, and one for the ordinary text that comes closest and
has to stay as it is. Text that is masked for no reason makes people switch masking
off.

A new token format needs a prefix or another fixed part that its issuer documents.
Without one it cannot be told from an ordinary word, so it does not fit here.

## Test data

Every secret in the tests is invented. Never add a real one, not even one that is
revoked. Put tokens together from parts, as `corpus_test.go` does. Otherwise
GitHub takes them for real and refuses the push.

## Rules of the code

- No option may take a rule away.
- What cannot be read is replaced and not passed on.
- No loop may read the same text again and again. `hostile_test.go` looks for that,
  so add the text that would do it to your loop.
- Masking never panics, and never changes what the caller passed in.
- There are no dependencies.

By contributing you agree that your work is licensed under the Apache License 2.0.
