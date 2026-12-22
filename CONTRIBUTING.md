# Contributing

Issues and pull requests are welcome. For anything bigger than a fix, please open
an issue first.

## Build and test

You need Go, in the version [go.mod](go.mod) names or newer.

```sh
go build ./cmd/sandbox-proxy
go test -race ./...
go vet ./...
```

CI runs these and `golangci-lint` on every pull request.

## Where things are

| | |
|---|---|
| `cmd/sandbox-proxy` | Starting up and shutting down |
| `internal/config` | The YAML, its validation, and watching `sandboxes_dir` |
| `internal/ca` | The CA and the certificates for intercepted hosts |
| `internal/proxy/proxy.go` | Recognizing sandboxes, the allow list, interception, credentials, the audit log |
| `internal/proxy/github.go`, `githubrefs.go` | GitHub's repository and branch rules |
| `internal/proxy/fastforward.go` | Telling from a push's commits that it isn't a force push |
| `internal/proxy/azuredevops.go` | The same for Azure DevOps |

`docs/notes` has the original design notes, in Turkish.

## What a change needs

- **Deny when in doubt.** If a request can be read in two ways, refuse it.
- **A test for what must be refused,** not only for what must work.
- **Docs:** a new option goes in [docs/configuration.md](docs/configuration.md).
- **Never log headers or bodies.** They hold credentials.

## Releasing

Push a `v*` tag on `main`. The `release` workflow tests, checks for known
vulnerabilities, and publishes Linux binaries for amd64 and arm64 with
`checksums.txt`.
