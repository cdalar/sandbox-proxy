# Security model

**Assumption:** everything in the sandbox is hostile, the agent included. The
host, the proxy and the servers you allow are trusted.

## What it guarantees

Given a firewall that makes the proxy the only way out
([how](deployment.md#2-the-firewall)):

- **The sandbox isn't given a real credential.** It is added after the request
  has left the sandbox. It isn't logged, and isn't sent over plain HTTP.
- **A sandbox reaches only the hosts, ports and repositories in its policy.**
  Anything not listed is denied, and a client that isn't recognized gets nothing.
- **The repository limit doesn't depend on the token.** Even a token for your
  whole account only works for the listed repositories.
- **A push can't delete a branch, take commits away from it (a force push), or
  change a tag.** What is already on a branch stays there.
- **What it did is in the audit log**, denials too: each request for intercepted
  hosts and plain HTTP, each connection for the ones that pass through.

It fails closed: an unknown key, an unreadable secret, a push it can't parse or a
path it can't read unambiguously is refused.

## What it doesn't do

- **It can't stop a program that goes around it.** That's the firewall's job.
- **An allowed host is a way out for data.** An agent that may push to a
  repository, or call an LLM, can put your code there. Allow little, and prefer
  hosts whose content only you control.
- **A credential can be used, though not seen.** Within the policy the agent can
  do what the token can: add commits to any branch, merge a pull request, spend
  money on an API. Give it a token with few permissions, and protect your
  branches.
- **A server that repeats its request gives the credential away.** Don't use
  `inject` for a host that echoes headers.
- **Connections that pass through aren't inspected.** For a rule without `inject`
  or repositories, the proxy connects to the host and port named, and doesn't
  check what is spoken there. Where many sites share a server (a CDN), a client
  may be able to ask that server for another site.
- **Inside allowed requests, bodies aren't read,** except to find which refs a
  request changes, and whether that only adds commits.
- **It isn't the sandbox.** Isolation from your machine comes from the microVM or
  container.

## What to protect on the host

| | If it leaks |
|---|---|
| `ca.key` | Its holder can impersonate any site to sandboxes that trust the CA. Created with mode 0600. To replace it: delete both CA files, restart, and install the new `ca.crt` in every sandbox. |
| The credentials | What they give access to. Keep them in files only the proxy's user can read. |
| A sandbox's proxy token | Use of that sandbox's policy, by anyone who can reach the proxy. Set `source_ip` too. |

Install the CA in sandboxes only, never in your own machine's or your users'
certificates.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
