# M5: sandbox-proxy'yi boxctl host'larına bağlama: plan

Durum: plan onaylandı (2026-12-10). A tamamlandı; D için secret yönetimi araştırılıyor.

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

### D. Secret'ların host'a taşınması (karar gerekiyor)

Proxy host'ta çalıştığı için gerçek secret'ların da host'ta olması gerekiyor.

**Önerim:** CLI her çalıştırmada sandbox dosyasını (secret'lar ve repo listesi dahil) host'taki `/run/sandbox-proxy/` altına yazsın. `/run` bellekte tutulan bir dosya sistemi (tmpfs); host yeniden başladığında silinir. Çalıştırma bitince dosya silinir.

- **Güven modeli genişlemiyor.** Host zaten VM'in belleğini ve diskini okuyabiliyor. Secret'ı VM'den host'a taşımak riski azaltır, artırmaz.
- **Taşıma yolu iki seçenekten biri:**
  - host-agent'a yeni bir job alanı eklemek, ya da
  - CLI'nın SSH ile doğrudan host'a yazması.
- **Sonra (M6):** GitHub token'ı yerine, host'ta görev başına GitHub App token'ı üretilir. O zaman GitHub token'ı kullanıcının makinesinden hiç çıkmaz.

### E. onctl CLI

- `onctl claude --egress proxy` (adı tartışılabilir) bayrağı eklenir. Bu bayrak verildiğinde:
  - VM'e gerçek key yerine sahte bir `ANTHROPIC_API_KEY` / OAuth token konur.
  - GitHub `forward` ve `store` kapatılır.
  - Sandbox dosyası şunlarla doldurulur:
    - `--repo` değerleri `github_repos` olur.
    - Gerçek key'ler `inject` kuralına girer.

## Bilinmeyenler

- **Claude Code'un konuştuğu host'lar:** `api.anthropic.com` dışındakiler (telemetri, OAuth yenileme vb.) bilinmiyor. İlk denemede audit log'daki deny satırlarıyla ölçülmeli.
- **OAuth token'ın header'ı:** `CLAUDE_CODE_OAUTH_TOKEN` ile giden header (`Authorization: Bearer`, ek bir beta header'ı var mı) doğrulanmalı.
- **Host'ta mevcut NAT/iptables kuralları:** host kurulum script'i görülmeden yeni kuralların bunlarla nasıl birleşeceği kesin değil.
- **`claude-agent` imajındaki yardımcılar:** `git-credential-boxctl` ve `gh` wrapper'ının proxy ile nasıl davranacağı görülmeli. Bunun için `boxctl-images` reposu gerekiyor.

## Sıra

1. **A:** bu repo; karar gerektirmiyor.
2. **B + C:** onctl, tek PR. Bayrak varsayılan olarak kapalı.
3. **D + E:** onctl; D'deki karara bağlı.
4. **Gerçek bir host'ta deneme:** Claude Code'un konuştuğu host'ları audit log'dan çıkarmak ve allowlist'i buna göre kesinleştirmek için.
