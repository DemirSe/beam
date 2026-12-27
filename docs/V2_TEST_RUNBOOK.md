# Beam v2 TR VPS test runbook (v1 ile yan yana)

Bu adımlar Ubuntu/Debian bir TR VPS üzerinde Beam v1'i TCP/443'te
dokunmadan bırakıp Beam v2'yi TCP/8443'te test etmek içindir. Gerçek
anahtar, `cert_pin`, `beam2://` linki ve config dosyalarını commit etmeyin;
geçici dosyaları `0600` tutun ve iş bitince silin.

## 1. v1'i koru, `[v2]` listener'ını ekle

- VPS'te TCP/443'ü (v1 `[server] listen`) değiştirmeyin.
- Mevcut `/etc/beam/config.toml` içine `[v2]` bloğunu ekleyin. Örnek
  (gerçek değerleri yerine koymayın, dosyada tutun):

```toml
[v2]
listen = "0.0.0.0:8443"
sni = "whatsapp.net"
cert_path = "/etc/beam/v2-cert.der"
key_path = "/etc/beam/v2-key.der"

[[v2.users]]
name = "phone"
key = "<GENERATED_KEY>"
```

- `cert_path` ve `key_path` birlikte verilir. Sertifika yeniden başlatmalar
  arasında korunur; üretilen anahtar `0600` olur. **Uyarı (ortak servis):**
  `deploy/beam.service` `ProtectSystem=strict` kullanır ve `/etc/beam` için
  `ReadWritePaths` tanımlamaz. `/etc/beam/v2-cert.der` ve
  `/etc/beam/v2-key.der` yoksa ortak servis ilk açılışta bunları
  oluşturamaz; `ExecStartPre`/başlatma başarısız olduğu için `beam` birimi
  başlamaz ve v1 de durur. Ortak yolda sertifika/anahtarı önceden sağlayın
  (`beam` sahipliği, anahtar `0600`; örneğin yazılabilir bir dizinde
  `cert_path`/`key_path` ile bir kez çalıştırıp dosyaları `/etc/beam` altına
  kopyalayın) veya izole `beam-v2.service` birimini kullanın; izole birimde
  `ReadWritePaths=/etc/beam-v2` sayesinde dosyalar ilk açılışta orada
  üretilebilir. İlk deneme için `[[v2.users]]` bloğunu geçici bir
  `beam generate-v2 --host <VPS_IP>` çıktısıyla doldurun.
- Güvenlik duvarında TCP/8443'ü yalnızca test için açın.
- **Önerilen (izole) yol:** v1'e (TCP/443) hiç dokunmamak için
  `deploy/beam-v2.service` dosyasını `/etc/systemd/system/beam-v2.service`
  olarak kurun ve `/etc/beam-v2/config.toml` ile ayrı servis olarak başlatın.
  `/etc/beam-v2/config.toml` **tam geçerli bir Beam config'i olmalıdır**
  (`[server]`, `[user]`, `[reality]`, `[log]`, `[limits]` ve `[v2]`) veya
  v2-only bir config olabilir (`[server]`, `[user]`, `[reality]` birlikte
  kaldırılır; `[v2]`, `[log]` ve `[limits]` kalır). Kısmi v1 bölümleri veya
  dinleyicisiz config `--check` ve başlatmayı reddettirir. Örnek izole
  şablon (tüm `<...>` yer tutucularını `beam generate` ve
  `beam generate-v2 --host <VPS_IP>` çıktısıyla değiştirin; örnek
  kimlik değerleri kullanmayın):

```toml
# /etc/beam-v2/config.toml — beam:beam, 0600
[server]
listen = "127.0.0.1:9443"   # test v1 listener'ı; üretim TCP/443'e dokunmaz

[user]
id = "<GENERATED_UUID>"
flow = "xtls-rprx-vision"

[reality]
private_key = "<GENERATED_REALITY_PRIVATE_KEY>"
short_ids = ["<GENERATED_SHORT_ID>"]
server_names = ["whatsapp.net"]
dest = "whatsapp.net:443"

[log]
level = "warn"

[limits]
max_connections = 1024
max_udp_destinations = 2048
handshake_timeout_ms = 60000
idle_timeout_ms = 1800000

[v2]
listen = "0.0.0.0:8443"
sni = "whatsapp.net"
cert_path = "/etc/beam-v2/v2-cert.der"
key_path = "/etc/beam-v2/v2-key.der"

[[v2.users]]
name = "phone"
key = "<GENERATED_KEY>"
```

  `beam-v2.service` içindeki `ReadWritePaths=/etc/beam-v2` sayesinde
  `ProtectSystem=strict` altında cert/key üretilebilir; dizin önceden
  oluşturulmalıdır:

```bash
sudo install -d -o beam -g beam -m 0700 /etc/beam-v2
if sudo test -e /etc/beam-v2/config.toml; then
  sudo cp -p /etc/beam-v2/config.toml "/etc/beam-v2/config.toml.bak.$(date +%s)"
fi
sudo install -o beam -g beam -m 0600 /dev/null /etc/beam-v2/config.toml
# içeriği yukarıdaki şablonla doldurun, sonra:
sudo beam --check -c /etc/beam-v2/config.toml
sudo systemctl daemon-reload
sudo systemctl enable --now beam-v2
```

- **Ortak servis kullanıyorsanız** önce yedek alın:
  `sudo cp /etc/beam/config.toml /etc/beam/config.toml.bak`.
  `[v2]` bloğu v1 (TCP/443) ile aynı `beam` unit'ini paylaşır; hatalı bir
  `[v2]` bloğu veya yazılamayan cert/key yolu ortak unit'in başlamasını
  engeller ve geri alınana kadar v1'i de durdurur.
- `sudo beam --check -c /etc/beam/config.toml` ile doğrulayın, sonra servisi
  yeniden başlatın: `sudo systemctl restart beam`. Başlamazsa yedekten geri
  dönüp `sudo systemctl restart beam` yapın.

## 2. `cert_pin` al, kullanıcı ve link üret

- Başlangıç logundan `cert_pin` değerini okuyun:

```bash
sudo journalctl -u beam-v2 -b --no-pager | grep "Beam v2 TLS 1.3 certificate ready"
```

İzole servis kullanmıyorsanız `-u beam-v2` yerine `-u beam` kullanın.
Log satırındaki `cert_pin=<43-karakter>` değerini kopyalayın. Gerekirse
`RUST_LOG=info`'yu inline shell değişkeni olarak değil, `sudo systemctl edit beam-v2`
(veya ortak servis için `sudo systemctl edit beam`) ile environment drop-in'i
olarak ekleyin (`[Service]` altına `Environment=RUST_LOG=info`) ve servisi
`sudo systemctl restart beam-v2` ile yeniden başlatın.

- Pin ile yeni kullanıcı ve `beam2://...&pin=...` linkini üretin:

```bash
(umask 077; beam generate-v2 --host <VPS_IP> --pin <CERT_PIN> > v2-user.txt)
```

Çıktıdaki `[[v2.users]]` bloğunu izole serviste `/etc/beam-v2/config.toml`
içindeki geçici blokla değiştirin ve `sudo systemctl restart beam-v2`
çalıştırın. Ortak serviste `/etc/beam/config.toml` içindeki geçici blokla
değiştirin (öncesinde yedek alın; hatalı blok ortak `beam` unit'ini ve v1'i
durdurur) ve `sudo systemctl restart beam` çalıştırın. `beam2://` linkini
`v2-link.txt` dosyasına alın (`chmod 600 v2-link.txt`). Sertifika dosyaları
kalıcı olduğu için `cert_pin` değişmez; logdan tekrar kontrol edebilirsiniz.

## 3. Canlı bağlantıyı güvenle test et

`v2-link.txt` dosyasını VPS'ten **istemci makinesine** güvenli bir kanalla
(ör. `scp`) aktarın; komut **istemcide**, VPS'te değil çalıştırılır:

```bash
beam-client --probe-v2 < v2-link.txt
```

Bu komut TUN varsayılan rotasını değiştirmeden TLS pini ve v2
kimlik doğrulamasını dener. Başarılı çıkış kodu `0` beklenir; hata
halinde çıktıyı ve sunucu logunu kontrol edin. `v2-link.txt` ve
`v2-user.txt` dosyalarını paylaşmayın, test sonunda silin.

## 4. VPS'te BBR aç

BBR ve `fq` için [`docs/VPS_BBR.md`](VPS_BBR.md) adımlarını uygulayın
ve `sysctl` çıktısında `bbr` / `fq` göründüğünü doğrulayın. Geri alma
adımları da aynı belgededir.

## 5. 3'lü benchmark

- Önce planı doğrulayın (hiçbir şey çalıştırmaz, dosya yazmaz):

```bash
bash -n scripts/bench-3way.sh
bash scripts/bench-3way.sh --dry-run
```

- Gerçek koşu için [`docs/BENCHMARK_3WAY.md`](BENCHMARK_3WAY.md) ve
  `scripts/bench-3way.sh` kullanın. Script istemci tarafındadır; A
  (sing-box) ve B (Beam v1) sunucu tarafında 443 kullanır, C (Beam v2)
  8443 kullanır. Üretim trafiğini sahip onayı olmadan benchmark'a dahil
  etmeyin.
- Retired `lab-hosted.yml` workflow'unu tetiklemeyin; GitHub Actions
  dispatch'i kullanmayın. `--out` dizinini commit etmeyin.

## 6. Geri alma

- İzole servis kullandıysanız `sudo systemctl disable --now beam-v2`
  çalıştırın; `/etc/beam-v2` ve `/etc/systemd/system/beam-v2.service`
  dosyalarını silin ve `sudo systemctl daemon-reload` çalıştırın. v1'e
  (TCP/443) dokunmayın.
- Yalnızca ortak servis kullandıysanız `/etc/beam/config.toml` içinden
  `[v2]` bloğunu ve `[[v2.users]]` satırlarını kaldırın. İzole servis
  kullandıysanız ortak `/etc/beam/config.toml` ve `beam` birimine
  dokunmayın. v1 `[server]` ayarına dokunmayın.
- Yalnızca ortak servis kullandıysanız `sudo beam --check -c
  /etc/beam/config.toml` ile doğrulayın ve (yedek alın; hatalı config
  ortak `beam` unit'ini ve v1'i durdurur) `sudo systemctl restart beam`
  çalıştırın. v1'in TCP/443'te çalışmaya devam ettiğini kontrol edin.
- İsteğe bağlı: `/etc/beam/v2-cert.der` ve `/etc/beam/v2-key.der`
  dosyalarını silin; TCP/8443 güvenlik duvarı kuralını kaldırın.
