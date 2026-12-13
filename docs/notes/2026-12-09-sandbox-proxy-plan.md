# sandbox-proxy: plan

Kaynak: "OnCTL Agent Harness design brief" oturumu, §7 ve §8 adım 7. Ayrıca `cdalar/onctl`
deposundaki `docs/plans/2026-12-09-1200-feat-overlay-knowledge-plan.md` dosyasının 5. adımı.
Ayrı bir proxy tasarım dokümanı yok. Brief'te yalnızca birkaç madde var ve "kendi planı olacak" deniyor.
Bu doküman o plan.

## 1. Problem

Firecracker microVM, host'u ajandan korur. Ama prompt-injection almış bir ajanın VM içindeki
şeyleri kötüye kullanmasını engellemez: kodu dışarı sızdırabilir, token çalabilir, zararlı push yapabilir.
Bugün Claude API key'i ve geniş yetkili bir GitHub token'ı VM'e veriliyor.

Hedef:
- Gerçek secret'lar VM'e hiç girmez.
- Ajanın gidebileceği host'lar ve (GitHub için) repo'lar allowlist ile sınırlanır.

## 2. Önemli tasarım kararı: proxy VM'in DIŞINDA çalışır

Brief'te açıkça "a proxy outside the VM" yazıyor. Proxy VM'in içine konursa amaç boşa çıkar:
secret'lar VM'de olur ve ajan proxy'nin config'ini ya da belleğini okuyabilir.

VM'e giren tek şey CA'nın **public** sertifikası. VM'in trust store'una eklenir.
Ayrıca `HTTPS_PROXY` ayarlanır.

```
 microVM (agent)                    host
 ┌──────────────────┐   tap0   ┌──────────────────────────────┐
 │ claude / git /gh │ ───────▶ │ proxy  :3128 (per-VM kimlik) │ ──▶ api.anthropic.com
 │ CA.crt (public)  │          │  CA.key, secrets, policy     │ ──▶ github.com (repo filtre)
 │ dummy API key    │          │  audit log (JSONL)           │  ✗  diğer her şey (403)
 └──────────────────┘          └──────────────────────────────┘
   nftables: tap0'dan yalnızca proxy:3128'e çıkış (SSH/22 dahil gerisi drop)
```

## 3. Kapsam (v0.1)

Tek binary, Go, mümkün olduğunca stdlib (`net/http`, `crypto/x509`, `crypto/tls`).
Gereksiz bir MITM kütüphanesi bağımlılığı yok.

1. **Explicit proxy.** `HTTP CONNECT` + düz HTTP. İstemciler `HTTPS_PROXY` ile gelir.
   Transparent mod (iptables redirect + SNI) sonraki sürüme kalır.
2. **Host allowlist.** Listede olmayan host'a 403 döner. Bloklanan istek log'a yazılır.
3. **MITM CA.**
   - İlk çalıştırmada root CA üretilir. Key host'ta kalır, `0600` izinle.
   - Leaf sertifikalar host başına anında üretilir ve cache'lenir.
   - MITM gerektirmeyen host'lar için `passthrough` seçeneği var: yalnızca allowlist uygulanır, TLS açılmaz.
4. **Credential injection.**
   - Kurala göre header set edilir. Örnekler: `x-api-key`, `Authorization: Bearer …`, git için Basic auth.
   - Ajan dummy bir değer gönderir. Proxy onu gerçek değerle değiştirir.
   - Secret kaynakları: env, file, komut çıktısı. Config'te düz metin secret tutulmaz.
5. **GitHub repo scoping.**
   - REST (`/repos/{owner}/{repo}/…`) ve git smart-HTTP (`/{owner}/{repo}.git/…`) path'leri task'ın repo listesine göre filtrelenir.
   - GraphQL varsayılan olarak bloklanır. Body parse etme işi sonraya kalır.
6. **Sandbox kimliği.** Her VM'in kendi policy'si olur. Kimlik iki yoldan biriyle belirlenir:
   - kaynak IP (tap arayüzü), ya da
   - `Proxy-Authorization` token'ı.
7. **Audit log.** JSONL formatında. Alanlar: zaman, sandbox, method, host, path, karar, status.
   Secret'lar asla log'lanmaz.

Bilinçli olarak **v0.1 dışında** kalanlar:
- transparent mod
- GraphQL parse
- GitHub App token mint etme
- kontrol API'si (policy'yi runtime'da değiştirme)
- HTTP/2 upstream optimizasyonu
- WebSocket

## 4. Config taslağı

```yaml
listen: 10.0.0.1:3128
ca: { cert: /etc/sandbox-proxy/ca.crt, key: /etc/sandbox-proxy/ca.key }
audit_log: /var/log/sandbox-proxy/audit.jsonl
sandboxes:
  - id: task-42
    match: { source_ip: 172.16.0.2 }      # veya proxy_token_env: TASK42_PROXY_TOKEN
    allow:
      - host: api.anthropic.com
        inject: { header: x-api-key, from_env: ANTHROPIC_API_KEY }
      - host: api.github.com
        github_repos: [cdalar/onctl]
        inject: { header: Authorization, prefix: "Bearer ", from_file: /run/sandbox-proxy/task-42/gh-token }
      - host: github.com
        github_repos: [cdalar/onctl]
        inject: { basic_auth: { user: x-access-token, from_file: /run/sandbox-proxy/task-42/gh-token } }
      - host: registry.npmjs.org
        mitm: false                        # passthrough, sadece allowlist
```

## 5. Kilometre taşları

Her adım ayrı bir PR olacak ve kendi başarı kriterine sahip.

| # | İş | Başarı kriteri (test) |
|---|----|------------------------|
| M0 | Repo iskeleti: `go.mod`, LICENSE, README, CI (test + vet + golangci-lint), goreleaser | CI yeşil, `go install` çalışıyor |
| M1 | CONNECT proxy + host allowlist + audit log | Allowlist'teki host'a `curl -x` ile gidiliyor; diğerine 403 dönüyor ve log satırı yazılıyor |
| M2 | CA üretimi + MITM + header injection | Test upstream'i (httptest TLS) inject edilen header'ı görüyor; istemcinin gönderdiği dummy değer upstream'e **ulaşmıyor** |
| M3 | GitHub REST + git smart-HTTP repo filtresi, GraphQL blok | İzinli repo'ya `git clone` çalışıyor; başka repo'ya 403 dönüyor; `/graphql` 403 dönüyor |
| M4 | Çoklu sandbox (IP / proxy token ile) | İki sandbox birbirinin credential'ını ve allowlist'ini kullanamıyor |
| M5 | Entegrasyon: VM imajına CA ve `HTTPS_PROXY`; boxctl-hostd'de nftables + proxy | Gerçek bir microVM'de `claude` çalışıyor; VM içinde `env` ve dosyalarda gerçek key yok |
| M6 | GitHub App installation token (task başına, repo-scoped, 1 saat) | Token süresi dolunca yenileniyor; scope dışı repo GitHub tarafında da reddediliyor |

M5 ve M6 bu repo'nun değil, `boxctl` ve `onctl` repolarının işi. Proxy bunlar için yalnızca bir arayüz sağlar.

## 6. Uygulama sırasında verilen kararlar

- **M2: `mitm` alanı yok.** Proxy bir host'un TLS'ini yalnızca o kuralda `inject` varsa açar, diğer host'larda TLS olduğu gibi geçer. Böylece ayrı bir `mitm: false` ayarına gerek kalmadı; M3'te `github_repos` da TLS açmayı gerektirecek.
- **M2: plain HTTP reddedilir.** `inject` olan bir host'a düz HTTP ile gelen istek 403 alır. Credential açık metin olarak gönderilmez, ama istek credential'sız da iletilmez.
- **M2: secret her istekte okunur.** Böylece dosya değişince yeni token yeniden başlatmaya gerek kalmadan kullanılır; M6'daki 1 saatlik token'lar için bu gerekli. Secret okunamazsa istek 502 alır ve upstream'e gitmez.
- **M3: Basic auth eklendi.** git için `inject: {basic_user: x-access-token, ...}` kullanılıyor.
- **M3: varsayılan olarak her şey reddedilir.** `github_repos` olan bir host'ta yalnızca tek bir repoyu adresleyen path'ler geçer; `/user`, `/search`, `/graphql` gibi repolar arası endpoint'ler 403 alır. Bu yüzden `gh` CLI'nin GraphQL kullanan komutları (ör. `gh pr create`) şimdilik çalışmaz.
- **M3: kanonik olmayan path'ler reddedilir.** `..`, `//` ve `%2F` içeren path'ler, sunucu bunları farklı yorumlayabileceği için reddedilir.
- **M3: yalnızca github.com.** GitHub Enterprise ve `raw.githubusercontent.com` / `codeload.github.com` henüz desteklenmiyor.

- **M4: üst düzey `allow` kaldırıldı, yerine `sandboxes` geldi.** İkisi birlikte olsaydı hiçbir sandbox'a uymayan bir istemci varsayılan policy'yi alırdı. Artık tanınmayan istemci 407 alıyor ve hiçbir yere ulaşamıyor.
- **M4: tanıma IP, token ya da ikisiyle.** İkisi birden tanımlıysa ikisi de eşleşmeli; böylece sızan bir token başka bir makineden işe yaramaz. Token'ın kendisi `Proxy-Authorization` header'ının Basic şifresi; kullanıcı adı dikkate alınmıyor.
- **M4: aynı IP'yi paylaşan sandbox'ların hepsinin token'ı olmalı.** Yalnızca IP ile tanımlanan bir sandbox, o IP'deki bütün istemcilerle eşleşir ve diğer sandbox'ların isteklerine kendi policy'sini uygulardı.
- **M4: IP spoofing'i proxy engellemez.** Host, her tap arayüzünde sahte kaynak adreslerini düşürmeli (M5'teki nftables kuralları).

## 7. Riskler / açık noktalar

- **Certificate pinning ve kendi CA store'unu kullanan araçlar.**
  - Node: `NODE_EXTRA_CA_CERTS` gerekir.
  - Python requests / certifi: `REQUESTS_CA_BUNDLE` gerekir.
  - Bunlar VM imajında ayarlanmalı.
- **Ajan proxy'yi atlayabilir mi?** Proxy bunu tek başına engelleyemez. nftables kuralı şart. Bu kural M5'in parçası.
- **Benzer projeler.**
  - Stripe smokescreen: egress allowlist sağlıyor ama MITM ve injection yok.
  - mitmproxy: Python'da yazılmış, genel amaçlı.
  - Farkımız: tek Go binary, sandbox başına policy, credential injection ve GitHub repo scoping.
  - Yayından önce isim ve fark kısa bir araştırmayla teyit edilmeli.
