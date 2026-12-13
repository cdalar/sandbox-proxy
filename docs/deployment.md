# Deployment

A working setup has four parts: the proxy as a service, a firewall that leaves
the sandbox no other way out, the proxy's CA in the sandbox, and a policy per
sandbox.

## With onctl

[onctl](https://github.com/cdalar/onctl) sets up all four for Firecracker
microVMs. Run the proxy on the bridge address, point onctl's `onctl.yaml` at it:

```yaml
fc:
  egressProxy:
    port: 3128
    caCert: /etc/sandbox-proxy/ca.crt
    sandboxesDir: /run/sandbox-proxy/sandboxes.d
```

and start an agent:

```sh
onctl -p fc claude --egress proxy --repo acme/shop --task "Fix the login bug"
```

The rest of this page is for setting it up yourself.

## 1. The proxy as a service

```sh
tar -xzf sandbox-proxy-linux-amd64.tar.gz sandbox-proxy
sudo install -m 755 sandbox-proxy /usr/local/bin/
```

`/etc/sandbox-proxy/config.yaml`:

```yaml
listen: 172.16.0.1:3128
audit_log: /var/log/sandbox-proxy/audit.jsonl
ca: {cert: /etc/sandbox-proxy/ca.crt, key: /etc/sandbox-proxy/ca.key}
sandboxes_dir: /run/sandbox-proxy/sandboxes.d
```

`/etc/systemd/system/sandbox-proxy.service`:

```ini
[Unit]
Description=Egress proxy for agent sandboxes
After=network.target

[Service]
ExecStart=/usr/local/bin/sandbox-proxy -config /etc/sandbox-proxy/config.yaml
Restart=always
RestartSec=2
ConfigurationDirectory=sandbox-proxy
LogsDirectory=sandbox-proxy
LogsDirectoryMode=0700
RuntimeDirectory=sandbox-proxy
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now sandbox-proxy
```

The `listen` address has to exist when the proxy starts: create the bridge first,
or let `Restart=always` try until it does.

## 2. The firewall

Without this, the rest is only a suggestion. The sandbox may reach the proxy's
port and nothing else: no other host, no DNS (the proxy looks names up), no IPv6,
no other sandbox. These are onctl's rules for a microVM at `172.16.0.2` behind
the TAP device `tap0`, with the proxy on the bridge address `172.16.0.1`:

```nft
table bridge egress_tap0 {
	chain from_vm {
		type filter hook prerouting priority -200; policy accept;
		iifname "tap0" ether saddr != 06:00:ac:10:00:02 drop
		iifname "tap0" ether type arp arp saddr ip != 172.16.0.2 drop
		iifname "tap0" ether type arp accept
		iifname "tap0" ether type ip ip saddr != 172.16.0.2 drop
		iifname "tap0" ip daddr 172.16.0.1 tcp dport 3128 accept
		iifname "tap0" ip daddr 172.16.0.1 tcp sport 22 accept   # answers to ssh from the host
		iifname "tap0" drop
	}
	chain to_vm {
		type filter hook forward priority -200; policy accept;
		oifname "tap0" ether type arp accept
		oifname "tap0" drop
	}
}
```

The MAC and source address checks matter: they stop one sandbox from posing as
another when you recognize sandboxes by `source_ip`.

## 3. Inside the sandbox

Add the proxy's `ca.crt` (never `ca.key`) to the system's certificates. On Debian
and Ubuntu:

```sh
cp ca.crt /usr/local/share/ca-certificates/sandbox-proxy.crt
update-ca-certificates
```

Then point programs at the proxy. Some bring their own certificates and need to
be told to use the system's. In `/etc/environment`:

```sh
HTTPS_PROXY=http://task-42:TOKEN@172.16.0.1:3128
HTTP_PROXY=http://task-42:TOKEN@172.16.0.1:3128
https_proxy=http://task-42:TOKEN@172.16.0.1:3128
http_proxy=http://task-42:TOKEN@172.16.0.1:3128
NO_PROXY=localhost,127.0.0.1
no_proxy=localhost,127.0.0.1
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt
```

Programs often refuse to start without a credential. Give them a placeholder that
looks like a real one; the proxy replaces it.

## 4. A policy per sandbox

Write it to `sandboxes_dir` when the sandbox starts, and delete it when the
sandbox goes:

```sh
d=/run/sandbox-proxy/sandboxes.d
mkdir -p $d
cat > $d/.task-42.tmp <<'YAML'
id: task-42
source_ip: 172.16.0.2
token: {from_file: /run/sandbox-proxy/task-42/proxy-token}
allow:
  - host: api.anthropic.com
    inject: {header: x-api-key, from_file: /run/sandbox-proxy/task-42/anthropic-key}
YAML
mv $d/.task-42.tmp $d/task-42.yaml
```

## Check it

From inside the sandbox:

```sh
curl https://api.anthropic.com/v1/models -H "anthropic-version: 2023-06-01"   # works, with no key
curl https://example.com                      # 403 from the proxy
curl --noproxy '*' -m 5 https://example.com   # must fail: no way around the proxy
```

The last one is the important one.

## Troubleshooting

| You see | Look at |
|---|---|
| Everything answers 407 | The token or source IP doesn't match. The proxy's log says if a sandbox file was skipped. |
| Certificate errors in one program only | It uses its own certificates: see the variables above. The proxy logs `tls handshake failed`. |
| Certificate errors everywhere | The sandbox doesn't trust `ca.crt`, or the CA was created again. |
| 502 for an internal server | Its certificate is from your own CA: set `upstream_ca`. |
| `gh pr create` fails | It uses GraphQL. Use [`gh api`](configuration.md#repository-rules). |
| A request never shows up in the audit log | The program ignores `HTTPS_PROXY`, and the firewall dropped it. |
