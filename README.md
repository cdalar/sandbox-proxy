# sandbox-proxy

An egress proxy for AI agent sandboxes. It runs on the host, outside the sandbox
(e.g. a Firecracker microVM), and is the sandbox's only way out to the network.

Goal: the agent never holds real secrets, and can only reach what its task needs.

| Feature | Status |
|---|---|
| HTTP CONNECT + plain HTTP proxy, host allowlist, JSONL audit log | done (M1) |
| Own CA, TLS interception, credential injection | done (M2) |
| GitHub repo scoping (REST + git smart-HTTP), GraphQL blocked | planned (M3) |
| Per-sandbox policy (source IP / proxy token) | planned (M4) |

See [docs/plans/2026-12-09-sandbox-proxy-plan.md](docs/plans/2026-12-09-sandbox-proxy-plan.md) (Turkish).

## Usage

```sh
go install github.com/cdalar/sandbox-proxy/cmd/sandbox-proxy@latest
sandbox-proxy -config config.example.yaml
HTTPS_PROXY=http://127.0.0.1:3128 curl https://api.anthropic.com   # allowed
HTTPS_PROXY=http://127.0.0.1:3128 curl https://example.com         # 403
```

A rule with `inject` makes the proxy terminate TLS for that host with a leaf
signed by its own CA (created on first start; the key is written with mode 0600)
and set the header from a secret the sandbox never sees. The secret is read on
every request, so rotating the file needs no restart. Sandboxes must trust
`ca.crt`. Rules without `inject` pass TLS through untouched, and plain HTTP to an
`inject` host is refused so a credential is never sent in cleartext.

Hosts match exactly (case-insensitive) on any port. The proxy alone cannot stop a
sandbox from bypassing it: firewall the sandbox so its only egress is the proxy.

## License

Apache-2.0
