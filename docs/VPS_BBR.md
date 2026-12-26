# Ubuntu / Debian VPS için BBR rehberi

BBR, TCP gönderim hızını gecikme ve kayba göre ayarlayan bir çekirdek
congestion control algoritmasıdır. Bu sayfadaki ayarlar VPS'in çekirdeğini
kapsar ve `sudo`/root yetkisi gerektirir.

## Etkinleştirme

1. Kalıcı ayar dosyasını oluşturun:

   ```bash
   sudo tee /etc/sysctl.d/99-bbr.conf >/dev/null <<'EOF'
   net.core.default_qdisc=fq
   net.ipv4.tcp_congestion_control=bbr
   EOF
   ```

2. Ayarları uygulayın:

   ```bash
   sudo sysctl --system
   ```

3. Doğrulayın:

   ```bash
   sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc
   ```

   Beklenen çıktı:

   ```text
   net.ipv4.tcp_congestion_control = bbr
   net.core.default_qdisc = fq
   ```

   İsteğe bağlı kontrol:

   ```bash
   sysctl -n net.ipv4.tcp_available_congestion_control
   ```

   Bu çıktıda `bbr` görünmelidir. Ayar dosyası kalıcıdır; yeniden başlatmadan
   sonra da geçerli kalır.

## Geri alma

```bash
sudo rm -f /etc/sysctl.d/99-bbr.conf
sudo sysctl -w net.ipv4.tcp_congestion_control=cubic
sudo sysctl -w net.core.default_qdisc=fq_codel
```

Ardından `sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc` ile
`cubic` ve `fq_codel` değerlerini doğrulayın.

## Android neden kernel BBR'sini açamaz?

Android uygulamaları root olmadan kullanıcı alanında (userspace) çalışır.
`sysctl` değerleri ve çekirdek TCP congestion control seçimi cihazın kendi
çekirdeğine aittir; uygulama bunları değiştiremez. Android'de kernel BBR'si
yalnızca root erişimi (veya root'lu özel çekirdek/ROM) ile açılabilir. Beam
uygulaması bu ayarı telefonun çekirdeğinde yapamaz.

VPS'te BBR, sunucudan telefon istemcisine giden TCP akışını (indirme yönü)
yönetir. Mobil bağlantıdaki kayıp ve gecikme değişimlerine rağmen sunucu,
gönderim hızını BBR ile daha iyi ayarladığı için kazanç çoğunlukla indirme
yönünde görülür. Yükleme yönü istemciden sunucuya gider ve istemci
çekirdeğinin congestion control davranışına bağlıdır; VPS BBR'si bu yönü
doğrudan hızlandırmaz. VPS ayarı sunucudaki tüm TCP akışlarını etkiler.
