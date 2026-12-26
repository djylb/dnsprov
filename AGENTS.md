# AGENTS.md

- Before you finish, `gofmt -l .` must print nothing and `go vet ./...` and
  `go test -race ./...` must pass.
- A provider is one file and one test file. Nothing else names a provider,
  except the list `fakes` in the tests.
- Names of methods, ways and parameters and the values of choices are permanent:
  users store them. Texts may change; they exist in "en" and "zh-CN".
- Nothing outside the standard library, no SDK of a provider.
- What a record set is and which values change is decided in zone.go only.
- Set Ability.Flatten only for a writable per-record CNAME setting at any
  name. Keep it on updates unless requested, omit it on proxied records and
  refuse unsupported requests before writing. Plan limits are KindRefused.
- Values of others at a name are never lost, not even when a call fails.
- Texts are labels, and one short line where a label does not suffice. A missing
  right is named in the error, not in advance.
- Tests never call a real provider.
- No secret in an error, a dump or a test's output.
- Commit subjects are short, English and imperative.
- Never commit host names of your own, IP addresses or credentials.
