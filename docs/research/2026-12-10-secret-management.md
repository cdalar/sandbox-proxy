# Sandbox'larda secret yönetimi: Claude Code, OpenShell ve diğerleri

Tarih: 2026-12-10. Amaç: M5-D kararı için, yani gerçek secret'ların nerede duracağını ve host'taki proxy'ye nasıl ulaşacağını belirlemek için.
Kaynaklar 2026-12-10'da okundu. Doğrulanamayan noktalar **[doğrulanmadı]** diye işaretli.

## Claude Code bulut oturumları (claude.ai/code)

Kaynaklar: https://code.claude.com/docs/en/claude-code-on-the-web, https://code.claude.com/docs/en/cloud-environments

- **Secret nerede:** Anthropic'in sunucularında, şifreli olarak. VM'e hiç girmiyor: "your GitHub credentials stay encrypted on Anthropic's servers and never enter a session's VM."
- **Kim ekliyor:** kullanıcı, web arayüzünden. Kaydedilen değer bir daha görüntülenemiyor. Değiştirmek için secret silinip yeniden ekleniyor.
- **Nasıl kullanılıyor:** her secret bir host listesi, bir header adı ve bir prefix ile tanımlanıyor. "Anthropic's agent proxy adds the key to requests for the hosts you list, after each request leaves the session's VM."
- **GitHub için:**
  - VM'deki `GH_TOKEN` değişkeninin değeri yer tutucu olarak `proxy-injected` yazıyor.
  - git, VM'de kapsamı daraltılmış bir credential kullanıyor; proxy bunu doğrulayıp gerçek token ile değiştiriyor.
  - Branch silme ve tag push reddediliyor.
  - API çağrıları oturumun repolarıyla sınırlı; GraphQL kapalı.
- **Bu oturumda doğrudan gözlenen (`/root/.ccr/README.md`):**
  - TLS, egress proxy'de yeniden açılıyor.
  - CA dosyası ortama otomatik kuruluyor: sistem trust store'u, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` ve diğer araçların CA ayarları.
  - Doğrudan `curl https://api.github.com/user` isteği, token gönderilmeden kullanıcının hesabını döndürdü. Yani credential host bazında proxy tarafından ekleniyor.
- **Self-hosted runner'lar için resmi tavsiye:**
  - "mint a short-lived, least-scoped token per session"
  - "Prefer on-demand runners, where the secret stays on the orchestrator host, which never runs user code."

## Claude Code sandbox-runtime (`srt`, açık kaynak)

Kaynaklar: https://github.com/anthropic-experimental/sandbox-runtime, https://code.claude.com/docs/en/sandboxing

- **Secret nerede:** aynı makinede, sandbox'ın dışında çalışan proxy'de.
- **`mask` modu:** sandbox'a gerçek değer yerine bir yer tutucu (sentinel) veriliyor. Proxy, yalnızca `injectHosts` listesindeki host'lara giden isteklerde yer tutucuyu gerçek değerle değiştiriyor.
- **TLS:** varsayılan olarak açılmıyor. `network.tlsTerminate` ayarıyla (MITM CA) açılabiliyor, ama ayar deneysel. "Masking requires `network.tlsTerminate`, so the real value only leaves over a verified TLS connection."

## Claude Managed Agents: vault

Kaynak: https://platform.claude.com/docs/en/managed-agents/vaults

- **Secret nerede:** workspace düzeyinde bir vault'ta. Değerler yalnızca yazılabiliyor, API yanıtlarında hiç dönmüyor.
- **Nasıl kullanılıyor:** sandbox'a yer tutucu veriliyor. "substituted with the real secret at egress. The agent never sees the secret value."
- **Self-hosted sandbox için:** "you can run your own proxy that replaces placeholder values with the real secrets at egress". Bu, sandbox-proxy'nin yaptığı şeyin ta kendisi.

## Header'lar (M5'teki "bilinmeyenler"den biri yanıtlandı)

Kaynak: https://code.claude.com/docs/en/llm-gateway-protocol

- **API key:** `ANTHROPIC_API_KEY` → `x-api-key` header'ı.
- **OAuth token:** `ANTHROPIC_AUTH_TOKEN` / claude.ai OAuth girişi → `Authorization: Bearer` header'ı. Bunun yanında `anthropic-beta` header'ında bir OAuth değeri de gidiyor. Bu değerin tam metni **[doğrulanmadı]**.

## NVIDIA OpenShell

Kaynaklar: https://docs.nvidia.com/openshell/latest/about/architecture, …/how-it-works/providers/overview, …/security/best-practices

- **Mimari:**
  - Gateway kontrol düzlemi görevini görüyor.
  - Her sandbox'ın yanında, güvenilen tarafta bir **supervisor** çalışıyor. Supervisor istekleri policy'ye göre denetliyor, credential'ları sağlıyor ve DNS'i kendisi çözüyor.
  - MicroVM modunda guest'in ağ cihazı yok; trafik vsock üzerinden supervisor'a gidiyor.
- **Secret nerede:** gateway veritabanında, AES-256-GCM ile şifreli. Vault ve Kubernetes Secrets sürücüleri de var. Bu bilgi yalnızca bir arama özetinden geldi, sayfanın tamamı okunmadı.
- **Supervisor'a ulaşması:** supervisor credential'ları gateway'den çekiyor. Sandbox'ta hiçbir secret ya da gateway anahtarı yok.
- **Yer tutucu kuralı:** ajan `openshell:resolve:env:…` gibi bir yer tutucu görüyor. Yer tutucu yalnızca üç koşulda çözülüyor: binary ve hedef policy'de izinli olmalı, host/port/path eşleşmeli, yer tutucu beklenen header'da olmalı. Koşullardan biri tutmazsa istek 403 ile reddediliyor.
- **Token yenileme:** gateway OAuth2, GitHub App ve AWS STS token'larını kendisi üretip yeniliyor. Refresh token'ları sandbox'a hiç girmiyor.
- **TLS:** her sandbox için geçici bir CA üretiliyor ve `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` değişkenlerine yazılıyor. TLS'i açılmayan bir host'a credential bağlamak için açık izin gerekiyor (`allow_uninspected_credentials`).

## Diğerleri

Bunlar arama özetlerinden; sayfaların tamamı okunmadı.

- **E2B:** secret'lar ağ kurallarında tanımlanıyor, egress proxy ekliyor.
- **Docker Sandboxes:** secret'lar host'taki proxy'de duruyor, sandbox yer tutucu görüyor.
- **Modal:** secret'lar proxy'de ekleniyor (beta).
- **Cloudflare Sandbox:** TLS kesme ve credential ekleme, bir Outbound Worker ile yapılıyor.

## Ortak desen

1. Gerçek secret **sandbox'ın dışında** duruyor ve dışarı giden istekte ekleniyor. İncelenen sistemlerin hepsi bunu yapıyor.
2. Secret'ın asıl kaynağı **kontrol düzleminde** (gateway veya vault): şifreli ve yalnızca yazılabilir. Proxy secret'ı ya oradan çekiyor ya da bir iş emriyle alıyor. Secret, kullanıcı kodunu çalıştıran makinede kalıcı olarak tutulmuyor.
3. Mümkün olduğunda **kısa ömürlü ve dar kapsamlı token** kullanılıyor: GitHub App, STS, OAuth refresh. Token'ı kontrol düzlemi üretiyor.
4. Sandbox'a **yer tutucu** veriliyor. Böylece `gh` gibi değişmemiş araçlar, kendi token'ları olmadan da çalışmayı reddetmiyor.

## sandbox-proxy için sonuç

Ayrıntılar M5 planının D bölümünde. Kısaca:

- **Bugün:** CLI kontrol düzlemi rolünü üstlensin. Gerçek değerleri her çalıştırmada host'taki tmpfs'e yazsın; VM yalnızca yer tutucu görsün.
- **Sonra:** secret'lar boxctl controller'da şifreli ve yalnızca yazılabilir bir depoda tutulsun. Host her VM için secret'ları oradan çeksin. GitHub için App token'ı controller üretsin (M6).
- **Proxy'nin mevcut davranışı:** sandbox-proxy header'ı her zaman ezip gerçek değeri koyuyor, VM'in gönderdiği değere bakmıyor. Bu, yer tutucu desenine eşdeğer ve daha basit; OpenShell'deki "yer tutucu beklenen yerde mi" kontrolüne de gerek bırakmıyor.
- **Araştırmadan çıkan yeni fikirler, ileride:**
  - GitHub'da branch silme ve force-push'u engelleyen fiil korumaları.
  - CA dosyasını VM içinde salt okunur yapmak.
