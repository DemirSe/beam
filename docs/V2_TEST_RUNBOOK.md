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

- `cert_path` ve `key_path` birlikte verilir. Dosyalar yoksa ilk açılışta
  üretilir, sertifika yeniden başlatmalar arasında korunur; anahtar
  `0600` olur. İlk deneme için `[[v2.users]]` bloğunu geçici bir
  `beam generate-v2 --host <VPS_IP>` çıktısıyla doldurun.
- Güvenlik duvarında TCP/8443'ü yalnızca test için açın.
- **Önerilen (izole) yol:** v1'e (TCP/443) hiç dokunmamak için
  `deploy/beam-v2.service` dosyasını `/etc/systemd/system/beam-v2.service`
  olarak kurun ve `/etc/beam-v2/config.toml` ile ayrı servis olarak başlatın.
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
sudo journalctl -u beam -b --no-pager | grep "Beam v2 TLS 1.3 certificate ready"
```

Log satırındaki `cert_pin=<43-karakter>` değerini kopyalayın. Gerekirse
`RUST_LOG=info`'yu inline shell değişkeni olarak değil, `sudo systemctl edit beam`
ile environment drop-in'i olarak ekleyin (`[Service]` altına
`Environment=RUST_LOG=info`) ve `sudo systemctl restart beam` çalıştırın.

- Pin ile yeni kullanıcı ve `beam2://...&pin=...` linkini üretin:

```bash
(umask 077; beam generate-v2 --host <VPS_IP> --pin <CERT_PIN> > v2-user.txt)
```

Çıktıdaki `[[v2.users]]` bloğunu `/etc/beam/config.toml` içindeki geçici
blokla değiştirin (öncesinde yedek alın; hatalı blok ortak `beam` unit'ini
ve v1'i durdurur), `beam2://` linkini `v2-link.txt` dosyasına alın
(`chmod 600 v2-link.txt`) ve `sudo systemctl restart beam` çalıştırın. Sertifika
dosyaları kalıcı olduğu için `cert_pin` değişmez; logdan tekrar kontrol
edebilirsiniz.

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

- `/etc/beam/config.toml` içinden `[v2]` bloğunu ve `[[v2.users]]`
  satırlarını kaldırın. v1 `[server]` ayarına dokunmayın.
- `sudo beam --check -c /etc/beam/config.toml` ile doğrulayın ve
  (yedek alın; hatalı config ortak `beam` unit'ini ve v1'i durdurur)
  `sudo systemctl restart beam` çalıştırın. v1'in TCP/443'te çalışmaya
  devam ettiğini kontrol edin.
- İsteğe bağlı: `/etc/beam/v2-cert.der` ve `/etc/beam/v2-key.der`
  dosyalarını silin; TCP/8443 güvenlik duvarı kuralını kaldırın.
