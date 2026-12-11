# M5: sandbox-proxy'yi boxctl host'larına bağlama: plan

Durum (2026-12-10): A, B, C, D (ilk aşama) ve E tamamlandı. Geriye gerçek bir host'ta deneme kaldı: `docs/plans/2026-12-10-m5-host-trial.md`.

- **A:** bu repo, PR #2 (`sandboxes_dir`).
- **B + C:** cdalar/onctl#1516: VM başına nftables kuralları, debugfs ile CA ve proxy ayarları, sandbox dosyası.
- **D + E:** cdalar/onctl#1518: `onctl -p fc claude --egress proxy`. Secret'lar host'ta `<sandboxesDir>/<vm>.secrets/` altında duruyor, VM'e yalnızca yer tutucular gidiyor.

## Bugünkü durum (araştırma özeti)

- **VM'leri kim çalıştırıyor:** host'taki `onctl host-agent` (eski adıyla `boxctl-hostd`). VM'ler onctl'in `fc` provider'ı ile oluşturuluyor.
  - Kod: `onctl/pkg/cloud/fc.go`, `onctl/internal/providerfc/common.go`.
- **Ağ:**
  - Tüm VM'ler tek bir bridge'e bağlı: `fcbr0`, `172.16.0.1/24`.
  - Her VM'in kendi tap arayüzü var.
  - Guest IP'si kernel komut satırında (`ip=`) veriliyor. IP'ler en düşük boş adresten dağıtılıyor ve yeniden kullanılıyor.
- **Egress filtresi:**
  - onctl'de hiç yok. NAT/iptables kuralları ayrı bir host kurulum script'inde ve o script bu oturumdaki hiçbir repoda yok.
  - VM'ler birbirine erişebiliyor. Sahte kaynak IP (spoofing) engellenmiyor.
- **Credential'lar:**
  - Kullanıcının makinesindeki onctl CLI'da duruyor ve SSH ile VM'e konuyor:
    - `ANTHROPIC_API_KEY` / `CLAUDE_CODE_OAUTH_TOKEN` → `/run/boxctl/<session>.env`
    - GitHub token'ı → `forward` modunda soket üzerinden, `store` modunda `gh auth` ile.
  - Host bu secret'ları bugün hiç görmüyor.
- **Görevin repo listesi:** CLI'da (`Options.Repos`).
- **Aynı bridge'de başka VM'ler de var:** onctl-runners'ın `gh-runner-*` VM'leri. Bunlara dokunulmamalı.
- **Bu oturumda olmayan repolar:**
  - `boxctl-io/boxctl`: controller.
  - `boxctl-io/boxctl-images`: `claude-agent` imajı.
  - Host kurulum script'i.

## Tasarım

### A. sandbox-proxy: sandbox'ları çalışma anında ekleme ve çıkarma (bu repo)

- Proxy tek bir config dosyasının yanında bir dizin de okuyor: `sandboxes_dir: /run/sandbox-proxy/sandboxes.d/`.
- Bu dizinde her dosya bir sandbox'ı tanımlıyor. Proxy dizini saniyede bir kontrol ediyor; dosya eklenince, silinince ya da değişince sandbox listesini yeniden yüklüyor. SIGHUP yerine bu yolu seçtim, çünkü onctl'in proxy sürecine sinyal göndermesi gerekmiyor; dosyayı yazması yetiyor. Dosyalar atomik yazılmalı (önce başka yere yaz, sonra rename).
- Geçersiz bir dosya reddedilir ve log'a yazılır; diğer sandbox'lar çalışmaya devam eder.
- Başarı kriterleri:
  - Yeni dosya eklendiğinde o sandbox, proxy yeniden başlatılmadan çalışmaya başlar.
  - Dosya silindiğinde sandbox hemen 407 alır.

### B. Host ağ kuralları (onctl `fc` provider)

- Bu kurallar yalnızca bunu açıkça isteyen VM'lere uygulanır (örneğin `egress: proxy`). Runner VM'leri etkilenmez.
- Her tap için nftables kuralları:
  1. **Anti-spoof:** tap'ten çıkan ve kaynak IP'si ya da MAC'i VM'inkinden farklı olan paket düşürülür.
  2. **Tek çıkış:** VM yalnızca `172.16.0.1:3128` adresine (proxy) bağlanabilir.
  3. **Geri kalan her şey düşürülür:** VM'den VM'e trafik, dışarıya SSH (22) ve DNS.
     - DNS'i de kapatmak bilinçli bir tercih. Proxy açıkça ayarlandığı için ismi proxy çözer, VM'in DNS'e ihtiyacı kalmaz. Bu sayede DNS üzerinden veri sızdırma yolu da kapanır.
  4. **İçeri gelen bağlantılar:** host'tan VM'e SSH (onctl'in kullandığı yol) açık kalır.
- Kuralların bağlanacağı yerler:
  - VM oluşturulurken (`Deploy`), devam ettirilirken (`Resume`) ve yeniden başlatılırken (`Restart`): tap oluşturulduktan sonra eklenir.
  - VM silinirken (`Destroy`) ve duraklatılırken (`Pause`): kaldırılır.
  - Kodun yeri: `LinuxNetworkManager`.
- Başarı kriterleri, gerçek bir VM'de:
  - `curl` doğrudan internete çıkamaz.
  - Proxy üzerinden yalnızca allowlist'teki host'lara erişilir.
  - Sahte IP kullanılırsa paket düşer.

### C. VM içi ayarlar

- VM'in diski (rootfs) hazırlanırken, bugün hostname'in yazıldığı aynı `debugfs` adımında şunlar yazılır:
  - CA sertifikası, sistemin güvendiği sertifika listesine eklenir.
  - `/etc/environment` içine şu değişkenler yazılır:
    - `HTTPS_PROXY` / `HTTP_PROXY`. Bu değer `http://<vm>:<token>@172.16.0.1:3128` biçiminde ve sandbox'ın proxy token'ını içeriyor.
    - `NO_PROXY`
    - `NODE_EXTRA_CA_CERTS`
    - `SSL_CERT_FILE`
    - `REQUESTS_CA_BUNDLE`
- Proxy token'ı gerçek bir secret değil; yalnızca hangi sandbox olduğunu belirtiyor. Ayrıca IP'ye bağlı olduğu için başka bir makineden kullanılamıyor.
- Başarı kriterleri:
  - VM içinde `claude`, `git` ve `gh api` proxy üzerinden çalışır.
  - VM'in env'inde ve dosyalarında gerçek bir key bulunmaz.

### D. Secret'ların yeri ve taşınması

Araştırma: `docs/research/2026-12-10-secret-management.md`. Claude Code bulut oturumları, OpenShell, E2B, Docker Sandboxes ve Modal'ın hepsi aynı deseni kullanıyor: gerçek secret sandbox'ın dışında durur, dışarı giden istekte proxy tarafından eklenir, sandbox yalnızca bir yer tutucu görür.

**Önerilen iki aşama:**

1. **Şimdi (M5): CLI kontrol düzlemi rolünü üstlenir.**
   - Her çalıştırmada onctl, sandbox dosyasını host'taki `/run/sandbox-proxy/sandboxes.d/<vm>.yaml` yoluna yazar. Dosya secret'ları, repo listesini ve proxy token'ını içerir. `/run` bellekte tutulan bir dosya sistemi (tmpfs) olduğu için dosya diske yazılmaz.
   - Dosya VM silinince kaldırılır. Taşıma yolu host-agent'a eklenecek yeni bir job alanı ya da doğrudan SSH olabilir.
   - VM'e yalnızca yer tutucular konur: `ANTHROPIC_API_KEY=proxy-injected`, `GH_TOKEN=proxy-injected`. Bu değişkenler tanımlı olmazsa `gh` ve `claude` çalışmayı reddediyor; proxy de yer tutucuyu her durumda gerçek değerle değiştiriyor.
   - Güven modeli genişlemez: host zaten VM'in belleğini okuyabiliyor, secret'lar bugün de VM'de.

2. **Sonra (M6): kontrol düzlemi boxctl controller'a geçer.**
   - Secret'lar controller'da şifreli ve yalnızca yazılabilir tutulur, tıpkı Claude Code'un "network secrets"ı ve OpenShell'in gateway'i gibi.
   - Host her VM için secret'ları controller'dan çeker ve yalnızca bellekte tutar.
   - GitHub için kullanıcının geniş yetkili token'ı yerine, controller her görev için repo kapsamlı ve 1 saatlik bir GitHub App token'ı üretir.

### E. onctl CLI

- `onctl claude --egress proxy` (adı tartışılabilir) bayrağı eklenir. Bu bayrak verildiğinde:
  - VM'e gerçek key yerine sahte bir `ANTHROPIC_API_KEY` / OAuth token konur.
  - GitHub `forward` ve `store` kapatılır.
  - Sandbox dosyası şunlarla doldurulur:
    - `--repo` değerleri `github_repos` olur.
    - Gerçek key'ler `inject` kuralına girer.

## Bilinmeyenler

- **Claude Code'un konuştuğu host'lar:** `api.anthropic.com` dışındakiler (telemetri, OAuth yenileme vb.) bilinmiyor. İlk denemede audit log'daki deny satırlarıyla ölçülmeli.
- **OAuth token'ın header'ı:** artık beta değerini bilmemiz gerekmiyor. VM'e yer tutucu bir `CLAUDE_CODE_OAUTH_TOKEN` veriliyor, Claude Code kendi `anthropic-beta` header'ını kendisi ekliyor, proxy yalnızca `Authorization` header'ını değiştiriyor. Claude Code'un yer tutucu token'ı kabul edip etmediği denemede görülecek.
- **Host'ta mevcut NAT/iptables kuralları:** host kurulum script'i görülmeden yeni kuralların bunlarla nasıl birleşeceği kesin değil.
- **`claude-agent` imajındaki yardımcılar:** `git-credential-boxctl` ve `gh` wrapper'ının proxy ile nasıl davranacağı görülmeli. Bunun için `boxctl-images` reposu gerekiyor.

- **`/etc/environment` ssh komutlarına uygulanıyor mu:** onctl VM'de komutları ssh ile çalıştırıyor. Proxy değişkenleri ancak imajın sshd'si PAM (`pam_env`) kullanıyorsa bu komutlara ulaşıyor. Ulaşmazsa trafik proxy'ye gitmez ve firewall'da düşer: güvenli ama çalışmaz. Debian/Ubuntu sshd'sinde bu varsayılan olarak çalışıyor (denendi); risk PAM'siz imajlarda.
- **`gh` ve GraphQL:** `github_repos` verilen bir kuralda proxy `/graphql`'i reddediyor. `gh pr create` gibi komutlar bu yüzden çalışmaz; `gh api` ile REST yolları çalışır. Bu yüzden `--task`, `--issue` ve `--pr` şimdilik `--egress` ile birlikte kullanılamıyor.

## Sıra

1. **A:** bu repo; karar gerektirmiyor.
2. **B + C:** onctl, tek PR. Bayrak varsayılan olarak kapalı.
3. **D + E:** onctl; D'deki karara bağlı.
4. **Gerçek bir host'ta deneme:** Claude Code'un konuştuğu host'ları audit log'dan çıkarmak ve allowlist'i buna göre kesinleştirmek için.
