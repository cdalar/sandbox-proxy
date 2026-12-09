# sandbox-proxy

An egress proxy for AI agent sandboxes. It runs on the host, outside the sandbox
(e.g. a Firecracker microVM), and is the sandbox's only way out to the network.

Goal: the agent never holds real secrets, and can only reach what its task needs.

| Feature | Status |
|---|---|
| HTTP CONNECT + plain HTTP proxy, host allowlist, JSONL audit log | done (M1) |
| Own CA, TLS interception, credential injection | planned (M2) |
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

Hosts match exactly (case-insensitive) on any port. The proxy alone cannot stop a
sandbox from bypassing it: firewall the sandbox so its only egress is the proxy.

## License

Apache-2.0
