# Roadmap

Where sandbox-proxy is going, in the order we plan to do it. For how it works
today, see the [README](../README.md) and the other documents in this folder.

## Where it is

The proxy itself is done: allowlist, audit log, its own CA, credential
injection, GitHub and Azure DevOps repository rules, branch-only pushes
without force, and a
policy per sandbox added and removed at runtime. With
[onctl](https://github.com/cdalar/onctl) it confines Firecracker microVMs and has
run Claude Code on a real host with no real key inside the VM
([the first trial](notes/2026-12-10-m5-host-trial.md)).

What's left is mostly around it: where the credentials come from, and making a
new setup work without trial and error.

## Next

### 1. Short-lived GitHub credentials

Today the GitHub token is the user's own: a fine-grained token that lasts as
long as they made it. Instead, each task gets a GitHub App installation token
for its repositories, which expires within the hour.

- The proxy needs no change: it reads a secret on every request, so a token
  renewed in its file is used at once.
- Minting and renewing the tokens is the control plane's job (onctl, or the
  boxctl controller below), not the proxy's.
- **Done when** a task runs longer than an hour without failing, and a
  repository outside the task is refused by GitHub too, not only by the proxy.

### 2. Credentials off the host's disk

Today onctl writes each sandbox's credentials to tmpfs on the host
(`<sandboxesDir>/<vm>.secrets/`, mode 0600). Instead, a control plane keeps
them encrypted and write-only, and the host fetches what a sandbox needs and
keeps it in memory.

- This is the pattern Claude Code's cloud sessions and OpenShell use
  ([research](notes/2026-12-10-secret-management.md)).
- Depends on the boxctl controller; the proxy may need a way to read a secret
  from somewhere other than a file or an environment variable.
- **Done when** no credential is written to the host's filesystem, tmpfs
  included.

### 3. A policy that works on the first try

Today a new setup starts with an empty allow list and grows it from the audit
log's denials. Instead, ship tested policies for the agents onctl runs
(Claude Code, OpenCode): the hosts each needs to install and run, and nothing
more.

- **Done when** a new VM installs and runs its agent with the shipped policy
  and no edits, and the audit log shows no denials for a plain task.

### 4. Firewall rules tested in CI

onctl's nftables rules are tested on a real bridge and network namespaces, but
only by hand, as root (`ONCTL_NFT_TEST=1`). Run that test in CI on a runner that
can.

- **Done when** a change that breaks a rule (the final drop, anti-spoofing,
  VM-to-VM) fails CI.

### 5. GitHub Enterprise Server

Repository rules for GitHub Enterprise Server hosts: the same checks as for
github.com, on its `/api/v3` paths.

## Then: 1.0

When the configuration format has held still through the items above: freeze
it, and from then on change it only in a major release.

## Not planned

- **Reading request bodies** beyond what a git push needs. The policy is about
  where a request goes and which repository it touches.
- **Being the sandbox.** Isolation comes from the microVM or container, and the
  firewall around it.
