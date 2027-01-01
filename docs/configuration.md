# Configuration

One YAML file, given with `-config` (default `config.yaml`). An unknown key is
an error, so a typo in a policy can't pass unnoticed. A complete example is
[config.example.yaml](../config.example.yaml).

## Top level

| Key | Required | What it is |
|---|---|---|
| `listen` | yes | Address to accept sandboxes on, e.g. `172.16.0.1:3128`. Use the address sandboxes reach, not `0.0.0.0`. |
| `audit_log` | no | File to append the audit log to, created with mode 0600. Empty: stderr. |
| `ca.cert`, `ca.key` | for rules with `inject` or repositories | The proxy's own CA. Both are created on first start if neither exists; it's an error if only one does. The root is valid for 5 years. |
| `sandboxes` | no | The sandboxes, see below. |
| `sandboxes_dir` | no | Directory with one more sandbox per `*.yaml` file, see [below](#adding-and-removing-sandboxes-at-runtime). |
| `upstream_ca` | no | PEM file of extra root certificates to trust, besides the system's, for intercepted hosts: for servers with a certificate from your internal CA. |

## A sandbox

| Key | Required | What it is |
|---|---|---|
| `id` | yes | Its name in the audit log. Unique. |
| `source_ip` | one of these two | The address its connections come from. |
| `token` | | The password it sends to the proxy: `http://anything:TOKEN@host:3128`. The user name is ignored. |
| `allow` | no | What it may reach, besides the defaults below. |
| `go_modules` | no | `false` turns off the default Go module access. |

By default every sandbox may also reach `proxy.golang.org` and
`sum.golang.org` on port 443 (TLS passes through untouched), so `go build` and
`go mod download` work. Set `go_modules: false` to remove them, or list either
host in `allow` to override the default rule. Modules whose source is fetched
directly from a VCS host need that host allowed too (or set `GOPROXY`
accordingly).

With both `source_ip` and `token`, both must match. Sandboxes can share a source
IP only if each of them has a token.

## A rule

| Key | What it is |
|---|---|
| `host` | Exact host name or IP, in any case. No wildcards. One rule per host: with two, the last one counts. |
| `ports` | The only ports allowed. Without it, every port of the host is. |
| `inject` | A credential to add, see below. |
| `github_repos` | Only these `owner/repo`. For `github.com` and `api.github.com`. |
| `azure_devops_repos` | Only these `collection/project/repo`. For any host. |

A rule with `inject`, `github_repos` or `azure_devops_repos` is **intercepted**:
the proxy opens the TLS connection to see the requests. Such a host is reachable
over HTTPS only, so a credential is never sent in the clear. Other rules pass
through unread.

List `ports` for a host that also serves things the sandbox must not reach, such
as an LLM server on the proxy's own machine:

```yaml
- host: 172.16.0.1
  ports: [8080]
```

### `inject`

Sets one request header, replacing what the sandbox sent.

| Key | What it is |
|---|---|
| `header` + optional `prefix` | Sets that header to the prefix and the secret. |
| `basic_user` | Sets `Authorization` to HTTP Basic with this user and the secret as password, as git needs. |
| `from_env` or `from_file` | Where the secret is. Read on every request. |

```yaml
inject: {header: x-api-key, from_env: ANTHROPIC_API_KEY}
inject: {header: Authorization, prefix: "Bearer ", from_file: /run/secrets/token}
inject: {basic_user: x-access-token, from_file: /run/secrets/gh-token}   # git on github.com
inject: {basic_user: pat, from_file: /run/secrets/ado-pat}               # Azure DevOps
```

A missing secret stops the proxy from starting. One that goes missing later makes
the request fail with a 502; it is not sent without its credential.

## Repository rules

Only paths that name one of the listed repositories are allowed. Paths that a
server could read differently (`..`, `//`, encoded slashes) are refused.

| | GitHub | Azure DevOps |
|---|---|---|
| Git over HTTPS, LFS | `/{owner}/{repo}` on `github.com` | `/{collection}/{project}/_git/{repo}` |
| REST API | `/repos/{owner}/{repo}/...` on `api.github.com` | `/{collection}/{project}/_apis/git/repositories/{repo}/...` |
| Refused, among others | `/graphql`, `/search`, `/user` | work items, other projects, a repository named by its ID |

The collection is the path before the project: `DefaultCollection` or
`tfs/DefaultCollection` on Azure DevOps Server, the organization on
`dev.azure.com`.

**GraphQL is refused** because the repository is in the request's body. So
`gh pr create` doesn't work behind the proxy; the REST API does:

```sh
gh api repos/acme/shop/pulls -f title="Fix login" -f head=fix-login -f base=main
```

**Pushes can only create or update branches.** Deleting a ref, or touching a tag
or anything else outside `refs/heads/`, is refused, over git and over the API's
ref endpoints (`git/refs` on GitHub; `refs`, `pushes` and `annotatedtags` on
Azure DevOps). Other API calls that change refs are still possible, such as
merging a pull request or creating a release. Limit those with the token's
permissions and with branch protection.

**Pushes can only add to a branch.** A force push that takes commits away, after
an amend, a rebase or a reset, is refused. Git doesn't say whether a push is
forced, so the proxy looks for proof that it isn't: the pushed commits must lead
back to the commit the branch is at. Without that proof the push is refused, also
in these harmless cases:

- **Fast-forwarding a branch to commits the server already has,** such as moving
  a branch up to `main`. The push then doesn't contain them. Use
  `git merge --no-ff` instead.
- **Updating a branch with Azure DevOps' `refs` API,** or with commits that name
  their own parents in its `pushes` API. Use git.
- **More than 32 MB of commits** (messages, not files) in one push. Push them in
  parts.

## Adding and removing sandboxes at runtime

With `sandboxes_dir`, every `*.yaml` file in the directory is one sandbox, with
the same keys as an entry of `sandboxes`. The directory is checked every second,
so whatever starts your sandboxes can add a file, and delete it afterwards.

- Write the file elsewhere and rename it into place, so that a half-written one
  is never read.
- A file that is invalid or clashes with another sandbox is skipped and logged.
  The others keep working.
- After a file is removed, new requests are refused. A connection that is already
  open carries on until it closes, so stop the sandbox too.

## Audit log

JSON lines: one per request for intercepted hosts and plain HTTP, one per
connection for those that pass through.

```json
{"time":"2026-12-13T16:40:33Z","level":"INFO","msg":"request","sandbox":"task-42","client":"172.16.0.2:59524","method":"GET","host":"api.github.com","path":"/repos/acme/shop/pulls","decision":"allow","status":200}
```

- `path` is there for intercepted and plain HTTP requests. For a connection that
  passes through, only the host is known.
- `decision` is `allow` or `deny`; `status` is the answer the sandbox got. An
  allowed request with status 502 didn't reach its server.
- Headers, bodies and query strings are never logged.

The proxy doesn't rotate the file. It keeps it open, so use logrotate's
`copytruncate`.

## What the sandbox sees

| Answer | Why |
|---|---|
| 407 | No sandbox matches: wrong token or source IP, or it isn't configured. |
| 403 | The host, port, repository or ref isn't allowed. The message says which, also in the JSON form GitHub's tools show. |
| 502 | The server can't be reached, its certificate isn't trusted (see `upstream_ca`), or the credential can't be read. |
