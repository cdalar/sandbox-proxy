# sandbox-proxy

An egress proxy for AI agent sandboxes. It runs on the host, outside the sandbox
(e.g. a Firecracker microVM), and is the sandbox's only way out to the network.

Goal: the agent never holds real secrets, and can only reach what its task needs.

| Feature | Status |
|---|---|
| HTTP CONNECT + plain HTTP proxy, host allowlist, JSONL audit log | done (M1) |
| Own CA, TLS interception, credential injection | done (M2) |
| GitHub repo scoping (REST + git smart-HTTP), GraphQL blocked | done (M3) |
| Per-sandbox policy (source IP / proxy token) | done (M4) |
| Sandboxes added/removed at runtime from a directory | done (M5-A) |

See [docs/plans/2026-12-09-sandbox-proxy-plan.md](docs/plans/2026-12-09-sandbox-proxy-plan.md) (Turkish).

## Usage

Linux binaries are on the [releases page](https://github.com/cdalar/sandbox-proxy/releases), or with Go:

```sh
go install github.com/cdalar/sandbox-proxy/cmd/sandbox-proxy@latest
sandbox-proxy -config config.example.yaml
HTTPS_PROXY=http://task-42:TOKEN@10.0.0.1:3128 curl https://api.anthropic.com   # allowed
HTTPS_PROXY=http://task-42:TOKEN@10.0.0.1:3128 curl https://example.com         # 403
```

Every client must match a configured sandbox, by `source_ip`, by `token` (the
password of HTTP Basic `Proxy-Authorization`; the user name is ignored) or by
both. A client matching none gets 407 and reaches nothing. Each sandbox has its
own allowlist and credentials, and every audit line names the sandbox. Several
sandboxes may share a source IP only if each has a token.

With `sandboxes_dir`, each `*.yaml` file in that directory is one more sandbox
(same fields as an entry of `sandboxes`). The directory is checked every second,
so a host can add a sandbox when it starts a VM and remove it when it destroys
the VM, without restarting the proxy. Write files atomically (write elsewhere,
then rename). A file that is invalid or conflicts with an earlier sandbox is
skipped and logged; the others keep working.

A rule with `inject` makes the proxy terminate TLS for that host with a leaf
signed by its own CA (created on first start; the key is written with mode 0600)
and set the header from a secret the sandbox never sees. The secret is read on
every request, so rotating the file needs no restart. Sandboxes must trust
`ca.crt`. Rules without `inject` pass TLS through untouched, and plain HTTP to an
`inject` host is refused so a credential is never sent in cleartext.

`github_repos` (only on `api.github.com` and `github.com`) also intercepts TLS
and allows only paths that name one of the listed repositories:
`/repos/{owner}/{repo}/...` on the API and git smart-HTTP / LFS paths on
github.com. Everything else is denied, including `/graphql` (the repository is in
the body) and cross-repository endpoints such as `/search` or `/user`. Paths that
are not canonical (dot segments, `//`, encoded slashes) are denied. Writes to
refs are limited to branches: a git push that deletes a ref or updates anything
outside `refs/heads/` (tags, notes) is denied as a whole, and so are the same
changes through the API's `/repos/{owner}/{repo}/git/refs` (DELETE, or a
non-branch ref in POST or PATCH). Other API endpoints that touch refs, such as
releases (which create tags) or branch renames, are left to the token's
permissions. Use
`inject: {basic_user: x-access-token, ...}` on github.com for git. Block SSH
(port 22) at the firewall so git cannot go around the proxy.

`azure_devops_repos` (any host: Azure DevOps Server or dev.azure.com) works the
same way for Azure DevOps. Each entry is `collection/project/repo`, where the
collection is the path before the project (`DefaultCollection`,
`tfs/DefaultCollection`, or the organization on dev.azure.com). Only git
(`/{collection}/{project}/_git/{repo}/...`) and the REST API's repository paths
(`/{collection}/{project}/_apis/git/repositories/{repo}/...`) are allowed, with
the repository named by name: a repository ID could be any repository. Paths
match without regard to case, as Azure DevOps matches them. Pushes are limited
to branches as above, over git and over the REST API's `refs` and `pushes`
endpoints; `annotatedtags` is denied. Inject the PAT with
`inject: {basic_user: pat, ...}`. Completing a pull request with
`deleteSourceBranch` is left to the PAT's permissions.

`upstream_ca` adds a PEM file of root certificates the proxy trusts when it
connects to intercepted hosts, for servers with certificates from an internal
CA.

Hosts match exactly (case-insensitive), on any port unless the rule lists
`ports`. List them for a host that also serves things the sandbox must not reach,
such as an LLM server on the proxy's own machine: without `ports` the sandbox
would reach everything listening there. The proxy alone cannot stop a
sandbox from bypassing it: firewall the sandbox so its only egress is the proxy.

## License

Apache-2.0
