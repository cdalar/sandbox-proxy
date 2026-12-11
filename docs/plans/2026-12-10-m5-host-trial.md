# M5: gerçek bir host'ta deneme rehberi

M5'in kodu tamamlandı (onctl #1516 ve #1518), ama gerçek bir Firecracker host'unda henüz çalıştırılmadı. Bu rehber, bir fc host'unda yapılacak ilk denemenin adımlarını ve neyin kontrol edileceğini anlatıyor. Amaç, M5'in başarı kriterini doğrulamak: microVM'de `claude` çalışıyor ve VM'in env'inde ya da dosyalarında gerçek bir key yok.

## Gerekenler

- `onctl -p fc` ile VM açabilen bir host: `/dev/kvm`, firecracker ve `fc` ayarları `onctl.yaml`'da hazır.
- Host'ta `nft`, `debugfs` ve `e2fsck` komutları kurulu.
- Her şey root olarak çalışıyor: onctl zaten tap oluşturmak için root istiyor. Proxy de onctl'in 0600 izinle yazdığı secret dosyalarını okuyabilmeli.
- Bir Claude token'ı (`onctl claude login`) ya da `ANTHROPIC_API_KEY`.
- Yalnızca denenecek repoya yetkisi olan, süreli, fine-grained bir GitHub token'ı.

## 1. sandbox-proxy'yi başlat

```sh
go install github.com/cdalar/sandbox-proxy/cmd/sandbox-proxy@latest
mkdir -p /etc/sandbox-proxy /var/log/sandbox-proxy
cat >/etc/sandbox-proxy/config.yaml <<'EOF'
listen: 172.16.0.1:3128              # fc bridge adresi (fc.network.cidr)
audit_log: /var/log/sandbox-proxy/audit.jsonl
ca:
  cert: /etc/sandbox-proxy/ca.crt    # ilk açılışta oluşturulur
  key: /etc/sandbox-proxy/ca.key
sandboxes_dir: /run/sandbox-proxy/sandboxes.d
EOF
sandbox-proxy -config /etc/sandbox-proxy/config.yaml
```

- Repo şimdilik private olduğu için `go install` ancak GitHub erişimiyle çalışır (`GOPRIVATE=github.com/cdalar`). Diğer yol: repoyu klonla ve `go build ./cmd/sandbox-proxy` çalıştır.
- Bridge (`fcbr0`) proxy başlamadan önce var olmalı, çünkü proxy onun adresini dinliyor. Bridge'i bir kez `onctl -p fc create` çalıştırmak oluşturur.
- `sandboxes_dir` boş olabilir. onctl her VM için oraya bir dosya yazar, proxy de saniyede bir yeniden okur.

## 2. onctl'e proxy'yi tanıt

`onctl.yaml` içinde, `fc:` altına:

```yaml
  egressProxy:
    port: 3128
    caCert: /etc/sandbox-proxy/ca.crt
    sandboxesDir: /run/sandbox-proxy/sandboxes.d
    # allow: VM'in kurulum için ihtiyaç duyduğu host'lar. İlk denemede boş bırak, 3. adımdaki audit log'a göre doldur.
```

## 3. Bir VM aç

```sh
onctl claude login        # bir kez; ya da --claude-auth api-key ile ANTHROPIC_API_KEY
ONCTL_GITHUB_TOKEN=github_pat_... onctl -p fc claude --egress proxy --repo OWNER/REPO
```

- onctl önce "Egress proxy: the VM reaches only sandbox-proxy..." satırını yazmalı.
- VM'in kurulumu (apt, Claude Code installer) ilk denemede büyük ihtimalle takılacak. Takıldığı host'ları audit log gösterir:

```sh
jq -r 'select(.decision=="deny") | .host' /var/log/sandbox-proxy/audit.jsonl | sort | uniq -c
```

- Bu host'ları `fc.egressProxy.allow` listesine `- host: <ad>` olarak ekle, VM'i `onctl -p fc destroy` ile sil ve yeniden dene.
- Hiç istek gelmiyorsa VM proxy'yi hiç kullanmıyor olabilir: bkz. "Bilinen riskler".

## 4. Kontrol listesi

VM'de (`onctl -p fc ssh <vm>`):

- [ ] `env | grep -iE 'token|key|proxy'`: Claude ve GitHub değerleri yer tutucu (`...proxy-injected`), `HTTPS_PROXY` proxy'yi gösteriyor.
- [ ] `grep -rs sk-ant- /root /run /etc`: gerçek bir key çıkmıyor (yalnızca yer tutucular).
- [ ] `curl -sS https://example.com`: 403, çünkü proxy allowlist'te değil.
- [ ] `curl -sS --noproxy '*' --max-time 5 https://1.1.1.1`: zaman aşımı, çünkü nftables doğrudan çıkışı düşürüyor.
- [ ] `claude -p "say hi"`: yanıt geliyor. Bu, proxy'nin token'ı eklediğini gösteriyor.
- [ ] Repoda `git push`: çalışıyor. Başka bir repoya `git clone`/`git push`: 403.
- [ ] `gh api repos/OWNER/REPO`: çalışıyor. `gh pr create`: reddediliyor (GraphQL; beklenen).

Host'ta:

- [ ] `nft list tables bridge`: VM için bir `onctl_egress_<tap>` tablosu var.
- [ ] `ls /run/sandbox-proxy/sandboxes.d`: `<vm>.yaml`, `<vm>.token` ve `<vm>.secrets/` var.
- [ ] `onctl -p fc pause <vm>` → tablo kalkıyor, sandbox dosyası duruyor. `onctl -p fc resume <vm>` → tablo geri geliyor.
- [ ] `onctl -p fc destroy <vm>` → tablo da, sandbox dosyaları da kalkıyor.
- [ ] Aynı bridge'deki runner VM'leri (`gh-runner-*`) etkilenmiyor.

## Bilinen riskler

- **Proxy değişkenleri ssh komutlarına ulaşmayabilir.** onctl komutları VM'de ssh ile çalıştırıyor. `/etc/environment` ancak imajın sshd'si PAM (`pam_env`) kullanıyorsa bu komutlara uygulanıyor.
  - Debian ve Ubuntu'nun sshd'sinde bu varsayılan olarak açık: `UsePAM yes`, ve `/etc/pam.d/sshd` içindeki `pam_env` `/etc/environment`'ı okuyor. `claude-agent` imajı bu yüzden etkilenmemeli (Debian tabanlı, `openssh-server`).
  - Bu, Ubuntu 24.04'ün sshd'siyle denendi (2026-12-10): `ssh host 'echo $HTTPS_PROXY'` gibi etkileşimsiz bir komut değeri görüyor.
  - PAM'siz bir imajda (örneğin Alpine'in sshd'si) değişkenler komutlara ulaşmaz. O zaman audit log'da hiç istek görünmez ve kurulum ağ hatasıyla durur.
- **Claude Code yer tutucu token'ı reddedebilir.** Yer tutucular gerçek token'lara benzetildi (`sk-ant-oat01-...`, `sk-ant-api03-...`), ama Claude Code'un yerel bir kontrol yapıp yapmadığı bilinmiyor.
- **Host'taki mevcut NAT/iptables kuralları.** onctl'in kuralları `bridge` ailesinde ve `prerouting` aşamasında, IP katmanındaki kurallardan önce çalışıyor. Yine de host kurulum script'indeki kurallarla birlikte denenmeli.

## Denemeden sonra

Şunları not et; sonraki adımları bunlar belirleyecek:

- Audit log'daki deny host'ları ve hangilerinin gerçekten gerektiği. Bunlar `fc.egressProxy.allow` için önerilen varsayılan liste olacak.
- Kontrol listesinde geçmeyen maddeler ve hata mesajları.
- `claude-agent` imajındaki `gh` wrapper'ının ve `git-credential-boxctl`'ün proxy ile nasıl davrandığı.

## İlk deneme: 2026-12-10, aimax

Host: aimax (fcbr0 172.16.0.1/24, kernel `vmlinux-overlay2`, imaj `claude-agent.ext4`). onctl `c8e4d73` (#1518 sonrası `main`), `--detach` ile `onctl -p fc claude --egress proxy --repo cdalar/onctl-runner-test2`.

- **Derleme hatası:** `.gitignore`'daki `sandbox-proxy` satırı `cmd/sandbox-proxy/` klasörünü de dışarıda bırakıyordu, o yüzden `main.go` repoya hiç girmemişti ve `go install` çalışmıyordu. Satır `/sandbox-proxy` oldu, `main.go` eklendi.
- **VM'de geçenler:**
  - Proxy değişkenleri ve CA `/etc/environment` ile ssh komutlarına ulaşıyor (birinci risk gerçekleşmedi).
  - Claude yer tutucu token'la çalışıyor; proxy gerçeğini ekliyor (ikinci risk gerçekleşmedi).
  - VM'in env'inde, dosyalarında ve onctl'in VM metadata'sında gerçek key yok.
  - `example.com` 403; doğrudan çıkış (`--noproxy`) zaman aşımı; 22. port kapalı.
  - Kendi reposuna clone ve push çalışıyor; başka bir repo 403.
  - `gh api` REST kendi reposunda çalışıyor; GraphQL (`gh pr list`, `gh pr create`) 403, beklendiği gibi.
- **Host'ta geçenler:**
  - Her VM için `onctl_egress_<tap>` tablosu; sandbox dosyaları 0600.
  - Pause tabloyu kaldırıyor, sandbox'ı bırakıyor; resume tabloyu geri getiriyor ve Claude yine çalışıyor.
  - Destroy tabloyu ve sandbox dosyalarını siliyor.
  - Aynı bridge'deki boxctl VM'leri etkilenmedi.
- **Audit log'daki deny'ler** (allowlist boşken):
  - `downloads.claude.ai`: Claude Code'un otomatik güncellemesi.
  - `http-intake.logs.us5.datadoghq.com`: Claude Code telemetrisi.
  - `herdr.dev`, `raw.githubusercontent.com`: imajın kurulumu.
  - Hiçbiri Claude'un çalışması için gerekmedi. Varsayılan allowlist'i boş bırakmayı öneriyorum.
- **Küçük bulgular:**
  - Proxy'nin 403 gövdesi JSON değil, bu yüzden reddedilen bir `gh api` "invalid character 's'" diye anlaşılmaz bir hata veriyor. Düzeltildi: tünel içindeki redler artık `{"message": "sandbox-proxy: ..."}` dönüyor ve GraphQL reddi REST yolunu (`gh api repos/{owner}/{repo}/...`) öneriyor.
  - `HOME` değiştirilerek çalıştırılan onctl'de `onctl ssh` ve `resume`, `ssh.privateKey` ayarına rağmen `~/.ssh/id_rsa` aradı; `-k` ile geçildi. Nedeni araştırılmadı.
