# Contributing to mcpguard

Contributions are welcome. Keep pull requests focused and include unit tests where behavior changes.

## Development setup

- Go 1.24 or newer.
- Run checks locally:

```sh
gofmt -w .
go vet ./...
go test -race -count=1 ./...
go build ./...
```

## Pull request guidelines

1. Scope each PR to a single rule, guard fix, middleware improvement, or documentation update.
2. Add tests covering both positive detection and negative (no false positive) cases.
3. For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue.
