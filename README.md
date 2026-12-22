# sandbox-proxy

[![ci](https://github.com/cdalar/sandbox-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/cdalar/sandbox-proxy/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/cdalar/sandbox-proxy)](https://github.com/cdalar/sandbox-proxy/releases)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Let a coding agent use your credentials without giving them to it.**

sandbox-proxy is an egress proxy for AI agent sandboxes. It runs on the host,
outside the sandbox, as the sandbox's only way out to the network. The agent
works with placeholder credentials; the proxy swaps in the real ones, and only
for the hosts and repositories you allow.

```mermaid
flowchart LR
  subgraph sandbox["Sandbox (a microVM)"]
    agent["Coding agent<br/>placeholder credentials"]
  end
  subgraph host["Your host"]
    proxy["sandbox-proxy<br/>policy + audit log"]
    secrets[("Real credentials")] --> proxy
  end
  agent -->|only way out| proxy
  proxy -->|real credential added| ok["Allowed: your LLM API,<br/>your Git repository"]
  proxy -. denied .-x no["Everything else"]
```

## Why

An agent that runs code you haven't read can be talked into things: a
malicious README, issue or dependency can tell it to send your tokens
somewhere. A sandbox protects your machine, but not a token you put inside it.

| Risk | What sandbox-proxy does |
|---|---|
| The agent leaks a token | It never has one. It sees a placeholder. |
| The agent sends your code to a stranger | It can only reach the hosts you list. |
| A token opens more than the task needs | Requests are limited to the repositories you list, whatever the token can do. |
| The agent deletes a branch, force-pushes over it or rewrites a tag with git | Pushes can only create branches and add to them. |
| You can't tell what happened | Every connection and every checked request is a line in an audit log. |

It is one static Go binary with a YAML file, and works with any sandbox whose
traffic you can force through it.

## Quick start

Try it on your own machine, without a sandbox. Get a Linux binary from the
[releases page](https://github.com/cdalar/sandbox-proxy/releases), or build it
with Go:

```sh
go install github.com/cdalar/sandbox-proxy/cmd/sandbox-proxy@latest
```

Write `config.yaml`:

```yaml
listen: 127.0.0.1:3128
ca: {cert: ca.crt, key: ca.key}   # created on first start
sandboxes:
  - id: demo
    token: {from_env: DEMO_TOKEN}
    allow:
      - host: example.com
      - host: httpbin.org
        inject: {header: Authorization, prefix: "Bearer ", from_env: API_KEY}
```

Start it with a pretend secret:

```sh
DEMO_TOKEN=letmein API_KEY=the-real-secret sandbox-proxy -config config.yaml
```

In another terminal, be the agent:

```sh
export HTTPS_PROXY=http://demo:letmein@127.0.0.1:3128

curl https://example.com      # works
curl https://github.com       # 403: not on the list

# Sends a placeholder. httpbin answers with the headers it received:
curl --cacert ca.crt -H "Authorization: Bearer placeholder" https://httpbin.org/headers
#   "Authorization": "Bearer the-real-secret"
```

What happened is in the audit log, here on the proxy's stderr:

```json
{"sandbox":"demo","client":"127.0.0.1:59523","method":"CONNECT","host":"github.com","path":"","decision":"deny","status":403}
```

> httpbin repeats what it was sent, which is handy here and wrong for real
> use: never add a credential for a host that can echo it back.

## How it works

1. **Who is asking?** Each sandbox is recognized by its source IP, a token, or
   both. Anyone else gets a 407 and reaches nothing.
2. **May it go there?** The host, and the port if you list ports, must be in
   that sandbox's `allow` list. Otherwise: 403.
3. **Is a credential or repository rule involved?** If not, the encrypted
   connection passes through untouched and the proxy can't read it.
4. **If so,** the proxy opens the TLS connection with its own CA, checks the
   request, sets the credential and sends it on over TLS. The sandbox has to
   trust that CA; its key never leaves the host.

Credentials are read again for every request, so rotating a file needs no
restart.

## Example: an agent on one GitHub repository

```yaml
sandboxes:
  - id: task-42
    source_ip: 172.16.0.2
    token: {from_file: /run/sandbox-proxy/task-42/proxy-token}
    allow:
      - host: api.anthropic.com
        inject: {header: x-api-key, from_file: /run/sandbox-proxy/task-42/anthropic-key}
      - host: github.com              # git clone, fetch, push: this repository only
        github_repos: [acme/shop]
        inject: {basic_user: x-access-token, from_file: /run/sandbox-proxy/task-42/gh-token}
      - host: api.github.com          # the REST API: this repository only
        github_repos: [acme/shop]
        inject: {header: Authorization, prefix: "Bearer ", from_file: /run/sandbox-proxy/task-42/gh-token}
```

Azure DevOps (Server and Services) works the same way with
`azure_devops_repos`, and a local LLM is a host with `ports`. Every option is in
the [configuration reference](docs/configuration.md).

## The proxy alone is not enough

`HTTPS_PROXY` is a request, not a wall: a program can ignore it. **Firewall the
sandbox so that the proxy is the only address it can reach.** The
[deployment guide](docs/deployment.md) has working nftables rules.

If your sandboxes are Firecracker microVMs, [onctl](https://github.com/cdalar/onctl)
does all of it (the VM, the firewall, the CA, the policy and the cleanup):

```sh
onctl -p fc claude --egress proxy --repo acme/shop --task "Fix the login bug"
```

## Documentation

| | |
|---|---|
| [Configuration](docs/configuration.md) | Every option, the repository rules, sandboxes at runtime, the audit log |
| [Deployment](docs/deployment.md) | systemd, the firewall, trusting the CA, using it with onctl, troubleshooting |
| [Security model](docs/security-model.md) | What it protects against, and what it doesn't |
| [Roadmap](docs/roadmap.md) | What comes next: short-lived GitHub tokens, credentials off the host, tested policies |
| [Contributing](CONTRIBUTING.md) | Building, testing and releasing; where things are in the code |
| [Reporting a vulnerability](SECURITY.md) | Please do it privately |

## Status

Young: used with onctl on Firecracker hosts, with GitHub, Azure DevOps Server,
Claude Code and OpenCode. The configuration format may still change before 1.0;
releases say so when it does. GitHub Enterprise Server has no repository rules
yet. What comes next is in the [roadmap](docs/roadmap.md).

## License

[Apache-2.0](LICENSE)
