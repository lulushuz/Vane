<p align="center">
  <img src="../../src-tauri/icons/icon.png" width="160" alt="Vane Logo">
</p>

<h1 align="center">Vane DPI</h1>

<p align="center">
  <strong>Gelişmiş DPI Engel Aşma ve Şifreli DNS Kontrol Merkezi — Zapret Motoru ile Güçlendirilmiştir</strong>
</p>

<p align="center">
  <a href="../../README.md"><img src="https://img.shields.io/badge/English-EN-blue?style=flat-square&labelColor=black" alt="English"></a>
  <a href="README.ru.md"><img src="https://img.shields.io/badge/Русский-RU-blue?style=flat-square&labelColor=black" alt="Русский"></a>
  <a href="README.zh.md"><img src="https://img.shields.io/badge/简体中文-ZH-yellow?style=flat-square&labelColor=black" alt="简体中文"></a>
  <a href="README.fa.md"><img src="https://img.shields.io/badge/فارسی-FA-green?style=flat-square&labelColor=black" alt="فارسی"></a>
</p>

<p align="center">
  <a href="https://archey.com.tr"><img src="../assets/archey-badge.svg" alt="Made By Archey"></a>
  <img src="https://img.shields.io/github/actions/workflow/status/lulushuz/Vane/releases.yml?style=flat-square&label=derleme&labelColor=black" alt="Derleme Durumu">
  <img src="https://img.shields.io/github/license/lulushuz/Vane?style=flat-square&color=blue&labelColor=black" alt="Lisans">
  <img src="https://img.shields.io/github/v/release/lulushuz/Vane?style=flat-square&color=blue&label=sürüm&labelColor=black" alt="Sürüm">
  <a href="https://discord.com/users/852103749228036136"><img src="https://img.shields.io/badge/Discord-lulushu-5865F2?style=flat-square&logo=discord&logoColor=white&labelColor=black" alt="Discord"></a>
</p>

<p align="center">
  <img src="../assets/VanePre.png" width="580" alt="Vane Masaüstü Arayüzü Önizlemesi">
</p>

---

## İçindekiler

- [1. Vane Nedir?](#1-vane-nedir)
  - [Vane Neleri Otomatikleştirir?](#vane-neleri-otomatikleştirir)
- [2. Temel Sistem Özellikleri](#2-temel-sistem-özellikleri)
  - [2.1. DNS Guard: Yerel Şifreli DNS Çözücü](#21-dns-guard-yerel-şifreli-dns-çözücü)
  - [2.2. AdBlock DNS Filtreleme](#22-adblock-dns-filtreleme)
  - [2.3. Çift Yığın (Dual-Stack) DNS Kill Switch](#23-çift-yığın-dual-stack-dns-kill-switch)
  - [2.4. Otomatik Kurtarma Watchdog Gözlemcisi](#24-otomatik-kurtarma-watchdog-gözlemcisi)
  - [2.5. SOCKS5 Upstream Proxy](#25-socks5-upstream-proxy)
  - [2.6. Uzaktan Preset Senkronizasyonu](#26-uzaktan-preset-senkronizasyonu)
  - [2.7. Etiketli Günlük Konsolu](#27-etiketli-günlük-konsolu)
  - [2.8. Platforma Duyarlı Otomatik Başlatma](#28-platforma-duyarlı-otomatik-başlatma)
  - [2.9. Ağ Değişikliği Algılama](#29-ağ-değişikliği-algılama)
- [3. Güvenlik ve Sistem Mimarisi](#3-güvenlik-ve-sistem-mimarisi)
  - [3.1. Tedarik Zinciri ve TOCTOU İkili Doğrulaması](#31-tedarik-zinciri-ve-toctou-i̇kili-doğrulaması)
  - [3.2. Yetki İzolasyonu ve Korumalı Alan Bütünlüğü](#32-yetki-i̇zolasyonu-ve-korumalı-alan-bütünlüğü)
  - [3.3. IPC ve WebView Sertleştirme](#33-ipc-ve-webview-sertleştirme)
- [4. Yerleşik Presetler ve Hızlı Engel Aşma Rehberi](#4-yerleşik-presetler-ve-hızlı-engel-aşma-rehberi)
- [5. Linux ve Windows Güvenlik Duvarı Mimarisi](#5-linux-ve-windows-güvenlik-duvarı-mimarisi)
  - [5.1. Windows: WinDivert Hattı](#51-windows-windivert-hattı)
  - [5.2. Linux: Birincil nftables Arka Ucu](#52-linux-birincil-nftables-arka-ucu)
  - [5.3. Linux: iptables Yedek Yaşam Döngüsü](#53-linux-iptables-yedek-yaşam-döngüsü)
  - [5.4. Yetim Kalan Filtre Kurtarma (Orphan Filter Recovery)](#54-yetim-kalan-filtre-kurtarma-orphan-filter-recovery)
- [6. Kurulum ve Kaynak Koddan Derleme](#6-kurulum-ve-kaynak-koddan-derleme)
  - [6.1. Sistem Gereksinimleri](#61-sistem-gereksinimleri)
  - [6.2. Kurulum Paketleri](#62-kurulum-paketleri)
  - [6.3. Derleme Adımları](#63-derleme-adımları)
  - [6.4. Doğrulama Kapıları (Testler)](#64-doğrulama-kapıları-testler)
- [7. Sorun Giderme, Sınırlamalar, Lisans ve Emeği Geçenler](#7-sorun-giderme-sınırlamalar-lisans-ve-emeği-geçenler)
  - [7.1. Sorun Giderme](#71-sorun-giderme)
  - [7.2. Teknik Sınırlamalar](#72-teknik-sınırlamalar)
  - [7.3. Emeği Geçenler ve Lisans](#73-emeği-geçenler-ve-lisans)
  - [7.4. Topluluk ve Destek](#74-topluluk-ve-destek)

---

## 1. Vane Nedir?

Vane, açık kaynaklı [zapret](https://github.com/bol-van/zapret) paket denetimi atlatma motorunu yöneten modern ve grafiksel bir masaüstü uygulamasıdır. Düşük seviyeli `winws` (Windows) ve `nfqws` (Linux) arka plan süreçlerini; Tauri v2, Rust, React 18 ve Zustand üzerine kurulu hafif bir kontrol paneline dönüştürür.

**Vane bir VPN değildir.** Trafiğinizi uzak bir sunucuya veya ticari proxy havuzuna yönlendirmez. Bunun yerine doğrudan yerel bilgisayarınızda çalışarak, giden bağlantıların el sıkışma paketlerini çekirdek seviyesinde mikro manipülasyonlara tabi tutar. Bu işlem, servis sağlayıcıların (İSS) Derin Paket İnceleme (DPI) donanımlarını yanıltır; bant genişliğinizde veya gecikme (ping) sürenizde kayıp yaşamadan engelli servislere erişmenizi sağlar.

### Vane Neleri Otomatikleştirir?

| Görev | Manuel Zapret Kurulumu | Vane ile |
|-------|------------------------|----------|
| **İkili Bütünlüğü** | Kontrolsüz yerel dosyalar | SHA-256 bildirimi + çalıştırma öncesi TOCTOU doğrulaması |
| **Motor Başlatma** | 20+ karmaşık CLI bayrağı | Tek tıkla `RuntimeCoordinator` durum yönetimi ve sınırlı otomatik yeniden başlatma |
| **DNS Şifreleme** | Karmaşık yerel stub ayarları | Dahili DoH / DoT şifreli DNS ve işlemsel geri alma (rollback) |
| **DNS Sızıntı Koruması** | Harici araçlar veya kontrolsüz sızıntı | Çift Yığın (IPv4 + IPv6) Kill Switch |
| **Güvenlik Duvarı** | Manuel sürücü/iptables komutları | Otomatik nftables / iptables / WinDivert kural yönetimi |
| **Çökme & Filtre Temizliği** | Kalan kurallar ve kopan internet | Windows Job Object + Linux Yetim Filtre Kurtarma (`linux-engine-filter.json`) |
| **Preset Yönetimi** | Metin dosyalarını elle düzenleme | Görsel düzenleyici, `.vane` paketi içe/dışa aktarma, imzalı uzak senkronizasyon |
| **Bağlantı Kontrolü** | Manuel curl veya ping testleri | Yapılandırılan hedefleri kontrol eden yerleşik sağlık rozeti |

---

## 2. Temel Sistem Özellikleri

### 2.1. DNS Guard: Yerel Şifreli DNS Çözücü

DNS Guard, `127.0.0.1:53` adresinde (Linux'ta yetkisiz kullanıcıda loopback NAT ile `15353` veya uygun yüksek porta düşerek) çalışan gömülü bir yerel DNS çözücüdür. Standart açık metinli UDP/TCP 53 portu DNS sorgularını yakalayarak şifrelenmiş kanallara aktarır.

| Sağlayıcı | Mod | Uç Nokta / Sunucu | Durum |
|-----------|-----|-------------------|-------|
| **Cloudflare** | Yerel Yönlendirici (DoH / DoT) & Sistem DNS | `https://cloudflare-dns.com/dns-query` | ✅ Destekleniyor |
| **Google** | Yerel Yönlendirici (DoH / DoT) & Sistem DNS | `https://dns.google/dns-query` | ✅ Destekleniyor |
| **AdGuard** | Doğrudan Sistem DNS | `94.140.14.14` / `94.140.15.15` | ✅ Destekleniyor (doğrudan DNS) |
| **Özel (Custom)** | Doğrudan Sistem DNS | Kullanıcı tanımlı IPv4 adres(ler)i | ✅ Destekleniyor (doğrudan DNS) |

**Protokol ve Yetenek Özeti:**

| Özellik | Durum |
|---------|-------|
| DNS-over-HTTPS (DoH) | ✅ Destekleniyor |
| DNS-over-TLS (DoT) | ✅ Destekleniyor |
| DNS-over-QUIC | ❌ Desteklenmiyor (DoH veya DoT kullanın) |
| Bellek içi DNS önbelleği | ✅ Destekleniyor (TTL uyumlu, 5.000 kayıtlık LRU sınırı) |
| Yerel alan adı yedek desteği (`.local`, `.lan`) | ✅ Destekleniyor |
| Eş zamanlılık sınırı | 100 paralel asenkron işlem |
| DoH için SOCKS5 proxy desteği | ✅ Destekleniyor (`socks5h://`, kimlik doğrulamasız) |
| Hata anında işlemsel geri alma | ✅ Destekleniyor (`DnsTransactionManager`) |

> [!NOTE]
> Kanonik preset dosyaları `.vane` uzantısını kullanır. Eski `.json` dosyaları da geriye dönük uyumluluk kapsamında içe aktarılabilir.

### 2.2. AdBlock DNS Filtreleme

DNS Guard, isteğe bağlı olarak 100.000'den fazla reklam, telemetri ve zararlı yazılım alan adını içeren [StevenBlack hosts listesini](https://github.com/StevenBlack/hosts) indirip önbelleğe alır. Etkinleştirildiğinde, engellenen bir alan adı sorgulandığında ağa istek çıkarılmadan doğrudan `0.0.0.0` yanıtı verilir.

### 2.3. Çift Yığın (Dual-Stack) DNS Kill Switch

Klasik DNS şifreleme yöntemlerinde, sistemdeki bazı uygulamalar doğrudan harici bir DNS sunucusunun açık 53 portuna sorgu göndererek sızıntıya neden olabilir. Vane Çift Yığın Kill Switch ile bu sızıntıları engeller:
- **Windows:** `netsh advfirewall` üzerinden tüm IPv4 (`0.0.0.0-127.0.0.0,127.0.0.2-255.255.255.255`) ve IPv6 (`::-::0,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`) açık DNS trafiğini engeller; yerel döngü trafiğine (`127.0.0.1` ve `::1`) dokunmaz.
- **Linux:** Root sahipli tipli `vane-net-helper` üzerinden `nftables` (birincil) veya `iptables`/`ip6tables` (yedek) kurallarıyla yerel döngü dışındaki düz metin 53 portu trafiğini engeller; DoH (`tcp dport 443`) ve DoT (`tcp dport 853`) trafiğini muaf tutar.

### 2.4. Otomatik Kurtarma Watchdog Gözlemcisi

Watchdog arka plan görevi, yapılandırılan hedef alan adını (varsayılan: `example.com`) etkin DoH veya DoT üst kaynağı üzerinden periyodik olarak sınar. Üç ardışık çözümleme hatasında `DnsTransactionManager` aracılığıyla sistem DNS ayarlarını geri yükler, Kill Switch ile yönlendiriciyi kapatır, güncel bayrakları diske yazar ve arayüzü bilgilendirir.

### 2.5. SOCKS5 Upstream Proxy

DoH uç noktalarının IP düzeyinde engellendiği ağlarda, DNS Guard'ın DoH sorguları kimlik doğrulamasız bir `socks5h://` upstream proxy üzerinden yönlendirilebilir; alan adı çözümlemesi proxy tarafında yapılır. Mevcut çözücüde DoT trafiği SOCKS5 üzerinden geçmediği için sızıntıyı önlemek amacıyla proxy etkinken DoT seçimi reddedilir.

### 2.6. Uzaktan Preset Senkronizasyonu

Doğrulanmış preset tanımlarını yapılandırılmış uzak bildirimden otomatik olarak çekebilirsiniz:
- Açılışta yerel önbellekten ağ gecikmesi beklemeden yüklenir.
- Arka plan güncellemeleri Minisign kriptografik imzalarıyla doğrulanır.
- Uzak presetler yerleşik varsayılan presetlerin üzerine yazamaz (çakışma koruması).

### 2.7. Etiketli Günlük Konsolu

Vane, motor çıktısını ve yapılandırılmış çalışma zamanı olaylarını gerçek zamanlı olarak kategorize eder:
- `[ENGINE]`: Zapret paket motoru yaşam döngüsü ve olayları.
- `[DNS]`: DNS Guard sorgu, watchdog, proxy ve önbellek işlemleri.
- `[PATTERN]`: Desen modu ve alan adı listesi güncellemeleri.
- `[SECURITY]`: Kill Switch durum değişiklikleri ve yetki/bütünlük kontrolleri.
- `[SYSTEM]`: Ayar kurtarma ve ağ değişikliği bildirimleri.
- `[ADBLOCK]`: Reklam ve izleyici engelleme listesi bildirimleri.
- `[ERROR]`: Hatalar ve kritik uyarılar.

Log satırları seçilebilir durumdadır, tek tıkla **Kopyala** ve backend ile eşzamanlı **Temizle** düğmeleri içerir; Geri Bildirim sekmesindeki **Tanılama Paketi** kartından kişisel verileri gizlenmiş rapor dışa aktarılabilir. Linux'ta NetworkManager bulunmadığında `systemd-resolved` (`resolvectl`) yedek DNS algılaması desteklenir.

### 2.8. Platforma Duyarlı Otomatik Başlatma

Vane, oturum başlangıcı entegrasyonunu işletim sistemine göre uyarlar:
- **Windows:** En yüksek ayrıcalık seviyesinde (`/rl highest`) Görev Zamanlayıcı görevi kaydeder; böylece her açılışta WinDivert sürücüsü için UAC onayı sormaz.
- **Linux:** XDG masaüstü otomatik başlatma girdisi (`~/.config/autostart/vane.desktop`) oluşturarak Vane'i sistem tepsisi modunda başlatır.

### 2.9. Ağ Değişikliği Algılama

- **Windows:** Ağ adaptörü değişikliklerini `WM_DEVICECHANGE` olayları üzerinden yoklama (polling) yükü olmadan dinler ve arayüzü bilgilendirir.
- **Linux:** Otomatik netlink ağ değişikliği izleyici henüz uygulanmamıştır; DNS durumu açılışta ve kullanıcı işlemlerinde yenilenir.

---

## 3. Güvenlik ve Sistem Mimarisi

```
+--------------------------------------------------------------------------+
|                             Vane Mimarisi                                |
+--------------------------------------------------------------------------+
|  [ Web UI: React 18 + Zustand ]                                          |
|         |                                                                |
|  [ Tauri IPC Köprüsü ] -- (Sıkı CSP, Yol & SSRF Beyaz Listesi)           |
|         |                                                                |
|  [ Rust Çekirdeği: RuntimeCoordinator, EngineManager, DnsTransaction ]   |
|  [ Tanılama: Panic Hook Çökme Raporu, Maskelenmiş Tanılama Paketi ]      |
|         |                                                                |
|   +-----+--------------------------------+                               |
|   | (Windows)                            | (Linux)                       |
|   v                                      v                               |
| [ WinDivert64.sys Sürücüsü ]       [ Helper üzerinden nftables/iptables ]|
| [ winws.exe Süreci ]               [ nfqws Süreci (İzole setcap) ]       |
| [ Windows Job Object (Otomatik Son)] [ Yetim Filtre Kurtarma Takibi ]    |
+--------------------------------------------------------------------------+
```

### 3.1. Tedarik Zinciri ve TOCTOU İkili Doğrulaması

Vane, ikili dosyaların ve yerleşik içeriklerin SHA-256 özetleri ile boyutlarını bildirim dosyalarında (`src-tauri/security/native-artifacts.json` ve `content-artifacts.json`) tutar. `winws`, `WinDivert64.sys` veya `nfqws` başlatılmadan önce `Sha256ArtifactIntegrityVerifier` Unix'te izin/sahiplik kontrollerini, boyut ve SHA-256 özetini doğrular; Windows'ta doğrulama sırasında dosya tanıtıcısı kısıtlı paylaşımla kilitlenir. Uzaktan güncellemeler ve uzak presetler Minisign Ed25519 imzası gerektirir (bkz. [SECURITY.md](../../SECURITY.md)).

### 3.2. Yetki İzolasyonu ve Korumalı Alan Bütünlüğü

- **Linux Yetki Sınırlandırması:** `pkexec setcap cap_net_admin,cap_net_raw+ep` yetkisi yalnızca izole edilmiş ve kopyalanmış `nfqws` ikili dosyasına atanır. Ana Tauri ikilisine (`current_exe`) hiçbir zaman capability verilmez; böylece WebKitGTK ve bubblewrap (`bwrap`) koruma alanı yetkisiz ve kararlı kalır.
- **Tipli Ayrıcalıklı Yardımcı:** Linux güvenlik duvarı, Kill Switch ve DNS NAT işlemleri; `pkexec` ile kurulan root sahipli `vane-net-helper` POSIX betiğine sıkı biçimde doğrulanan konumsal argümanlarla çağrı yapılarak yürütülür (kullanıcı girdisi kabuk enterpolasyonuna girmez).
- **Windows FFI İzolasyonu:** `unsafe` Rust kodları dar Win32 RAII/FFI sınırlarıyla kısıtlanmıştır (Job Object yönetimi `job.rs`, süreç belirteci yetki sorgusu ve canlılık kontrolü).

### 3.3. IPC ve WebView Sertleştirme

- **Minimum İzin Politikası:** `default.json` yapılandırmasında `shell:allow-execute`, `fs:allow-read`, `fs:allow-write` kapalıdır; `dialog:default` ile pencere büyütme/küçültme izinleri yalnızca `settings` penceresiyle sınırlıdır.
- **Dizin Atlama (Path Traversal) Koruması:** `resolve_safe_export_path`, dışa aktarma işlemlerini yalnızca İndirilenler, Belgeler, Masaüstü ve Temp dizinleriyle ve `.vane` / `.json` uzantılarıyla sınırlar.
- **SSRF Koruması:** `get_engine_health` komutu en fazla 16 hedefle (`MAX_HEALTH_TARGETS`) sınırlandırılmıştır ve `is_public_ip` ile özel/loopback/CGNAT ağ IP'lerine sorgu atılması önlenir.
- **Hostlist Doğrulaması:** Presetler keyfi `--hostlist=` veya `--hostlist-exclude=` yolu içeremez; Pattern modu kanonikleştirilmiş alan adı listelerini yalnızca Vane uygulama veri dizininde oluşturur.

---

## 4. Yerleşik Presetler ve Hızlı Engel Aşma Rehberi

Vane, [`presets/builtin.json`](../../presets/builtin.json) içinde tanımlı 12 yerleşik presetle gelir:

| Preset ID | Ad | Hedef Portlar | Temel Strateji | Kategori |
|-----------|----|---------------|----------------|----------|
| `default` | **Default** | TCP `80,443`, UDP `443` | `fake,multidisorder`, `split-pos=1`, `badseq`, `autottl` | `standard` |
| `aggressive-ttl` | **Aggressive TTL Strict** | TCP `80,443` | `fake`, `ttl=5`, `badseq` | `desyncFake` |
| `standard-split` | **Standard Split** | TCP `80,443` | `multisplit`, `split-pos=2` | `standard` |
| `youtube-quic` | **YouTube & QUIC Focus** | UDP `443` | `fake`, `autottl` | `quic` |
| `discord-voip` | **Discord & VoIP Fix** | UDP `50000-65535` | `fake`, `any-protocol`, `cutoff=d3` | `aggressive` |
| `deep-fragmentation` | **Deep Fragmentation** | TCP `443` | `syndata,multisplit`, `md5sig`, `split-pos=1` | `fragment` |
| `heavy-censorship` | **Heavy Censorship Evasion** | TCP `80,443` | `fake`, `repeats=6`, `any-protocol`, `cutoff=d3` | `aggressive` |
| `lightweight-gaming` | **Lightweight Gaming** | TCP `443` | `multisplit`, `split-pos=1` | `desync` |
| `oob-advanced` | **Faked Split Advanced** | TCP `443` | `fakedsplit`, `split-pos=1` | `desyncFake` |
| `https-sni-ghost` | **HTTPS SNI Ghost** | TCP `443` | `syndata,fake`, `autottl`, `md5sig` | `fragment` |
| `tr-1` | **TR 1 (Classic Split)** | TCP `80,443`, UDP `443` | `split`, `split-pos=4`, `md5sig`, `autottl` | `standard` |
| `tr-2` | **TR 2 (MultiSplit Focus)** | TCP `80,443`, UDP `443` | `multisplit`, `split-pos=1`, `badseq`, `autottl` | `standard` |

> [!TIP]
> **Ayrıntılı Teknik Başvuru:** Paket akış şemaları, TCP segmentasyon yöntemleri, yanıltma modları (`badsum`, `badseq`, `md5sig`) ve parametre açıklamaları için [DPI ve Zapret Dahili Protokol Referansı](../DPI_AND_ZAPRET_INTERNALS.tr.md) kılavuzunu inceleyebilirsiniz.

---

## 5. Linux ve Windows Güvenlik Duvarı Mimarisi

```
+--------------------------------------------------------------------------+
|                        Linux Paket İşleme Döngüsü                        |
+--------------------------------------------------------------------------+
| Giden Paket                                                              |
|       |                                                                  |
|       v                                                                  |
| [ vane-net-helper üzerinden nftables / iptables OUTPUT ]                 |
|   |-- (oifname "lo" return) -------------> Yerel döngüyü atla            |
|   |-- (mark 0x40000000 return) ----------> nfqws tarafından üretileni atla|
|   +-- (tcp/udp hedef portları) ----------> NFQUEUE 1024..=61023 (bypass) |
|                                                     |                    |
|                                                     v                    |
|                                            [ nfqws süreci ]              |
|                                            Desync uygula & geri enjekte et|
+--------------------------------------------------------------------------+
```

### 5.1. Windows: WinDivert Hattı

Windows platformunda Vane, imzalı `WinDivert64.sys` çekirdek sürücüsüyle çalışan `winws-x86_64-pc-windows-msvc.exe` sürecini yönetir. Süreç ömrü `KILL_ON_JOB_CLOSE` bayrağıyla bir Windows Job Object nesnesine bağlanır. Vane kapandığında veya çöktüğünde işletim sistemi sürücü filtrelerini ve süreci otomatik olarak temizler.

### 5.2. Linux: Birincil nftables Arka Ucu

`nftables` bulunan Linux dağıtımlarında Vane kuralları `vane-net-helper` üzerinden yönetir:
- **Nesil Bazlı Tablolar:** Her motor başlatılışında benzersiz `vane_tbl_<prefix>_g<generation>` tablo adı ve `1024..=61023` aralığında dinamik bir NFQUEUE numarası kullanılır; böylece gecikmeli temizlik görevleri yeni motor nesilleriyle çakışmaz.
- **Yerel Döngü ve Mark Muafiyeti:** `oifname "lo" return` yerel DNS/loopback trafiğini korur; `meta mark and 0x40000000 == 0x40000000 return` yeniden enjeksiyon döngülerini engeller.
- **Port Aralığı Korunumu:** `50000-65535` gibi port aralıkları tekil porta indirgenmeden korunur.

### 5.3. Linux: iptables Yedek Yaşam Döngüsü

`nftables` bulunmayan sistemlerde `vane-net-helper`, nesil bazlı özel `iptables` / `ip6tables` zincirleri oluşturur, `0x40000000` mark muafiyeti ile `NFQUEUE --queue-num <qnum> --queue-bypass` kurallarını ekler ve kapanışta zincirleri temiz biçimde kaldırır.

### 5.4. Yetim Kalan Filtre Kurtarma (Orphan Filter Recovery)

Linux güvenlik duvarı, DNS NAT ve Kill Switch sahiplik kayıtları kurallar uygulanmadan önce diske yazılır (`linux-engine-filter.json`, `linux-dns-nat.json` ve Kill Switch metaverisi). Açılışta kimlikler sıkı beyaz listelerle doğrulanır ve kalıntı kurallar yeni oturum başlamadan temizlenir.

---

## 6. Kurulum ve Kaynak Koddan Derleme

### 6.1. Sistem Gereksinimleri

| Platform | Minimum İşletim Sistemi | Bağımlılıklar | Yetki Seviyesi |
|----------|-------------------------|---------------|----------------|
| **Windows** | Windows 10 (1809+) veya Windows 11 | Yok (WinDivert sürücüsü gömülüdür) | Yönetici (UAC izni) |
| **Linux** | Ubuntu 22.04+, Debian 12+, Fedora 38+, Arch | `libwebkit2gtk-4.1`, `nftables` veya `iptables`, `polkit`, `libcap`, `NetworkManager` | Standart kullanıcı (helper ve `nfqws` için `pkexec`) |

### 6.2. Kurulum Paketleri

Resmi derlemeleri [GitHub Releases](https://github.com/lulushuz/Vane/releases) sayfasından edinebilirsiniz:
- **Windows:** `Vane_0.4.0_x64-setup.exe` (NSIS kurulum paketi).
- **Linux:** `vane_0.4.0_amd64.deb`, `.rpm` paketi veya taşınabilir `.AppImage` dosyası.

```bash
# Debian / Ubuntu kurulumu
sudo dpkg -i vane_0.4.0_amd64.deb

# AppImage çalıştırma
chmod +x Vane_0.4.0_amd64.AppImage
./Vane_0.4.0_amd64.AppImage
```

### 6.3. Derleme Adımları

Kaynak koddan derlemek için:

```bash
# 1. Depoyu klonlayın
git clone https://github.com/lulushuz/Vane.git
cd Vane

# 2. Frontend bağımlılıklarını kurun
npm install

# 3. Geliştirici modunda başlatın
npm run tauri dev

# 4. Üretim sürümünü derleyin
npm run tauri build
```

### 6.4. Doğrulama Kapıları (Testler)

Kod tabanında değişiklik yaparken aşağıdaki doğrulama kapılarının geçtiğinden emin olun:

```bash
# Sürüm tutarlılığı ve artefakt bildirim doğrulaması
node scripts/release/check-version.cjs
node scripts/audit/update-artifact-manifest.js

# Rust biçimlendirme, Clippy ve birim/karakterizasyon testleri
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --workspace --all-targets --all-features --locked -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked

# Frontend testleri, TypeScript denetimi ve üretim derlemesi
npm test
npm run build
```

---

## 7. Sorun Giderme, Sınırlamalar, Lisans ve Emeği Geçenler

### 7.1. Sorun Giderme

| Belirti | Olası Neden | Çözüm Adımı |
|---------|-------------|-------------|
| **Windows'ta motor başlamıyor** | Başka bir WinDivert aracı açık | GoodbyeDPI veya benzeri yazılımları kapatın |
| **DNS çözümlemesi çalışmıyor** | DoH uç noktası İSS tarafından engelli | DNS ayarlarından (DoH ile) SOCKS5 upstream proxy özelliğini açın |
| **Linux'ta başlatma sırasında korumalı alan hatası** | Ana ikiliye capability atanmış | `setcap` komutunun yalnızca kopyalanmış `nfqws` ikilisine verildiğinden emin olun |
| **Discord sesli sohbette takılma** | UDP port aralıkları kapalı | `discord-voip` presetini seçin |
| **Gezinirken yüksek gecikme** | Pencere boyutu (`wssize`) çok düşük | `--wssize` değerini artırın veya standart presetlere dönün |
| **Linux'ta yeniden başlatma sonrası kural kalması** | Önceki oturum düzensiz kapandı | Vane açılışta eski kuralları otomatik olarak temizler |

### 7.2. Teknik Sınırlamalar

Paket manipülasyonu mantıksal ağ sınırları dahilinde çalışır:
- **IP Düzeyinde Engelleme:** İSS hedef sunucunun IP adresine giden trafiği tamamen düşürüyorsa, paket manipülasyonu bağlantıyı kurtaramaz. Bu durumda VPN veya proxy kullanılmalıdır.
- **Şeffaf TCP Proxy:** İSS trafiği sonlandırıp kendi vekili üzerinden sıfırdan kuruyorsa gönderilen sahte paketler etkisiz kalır.
- **Kök Sertifika Denetimi:** Kurumsal ağlarda istemciye yüklenen özel CA sertifikalarıyla yapılan SSL incelemeleri paket manipülasyonuyla aşılamaz.

### 7.3. Emeği Geçenler ve Lisans

- **[zapret](https://github.com/bol-van/zapret)** (bol-van): Paket manipülasyon çekirdeği (`winws` ve `nfqws`).
- **[WinDivert](https://reqrypt.org/windivert.html)** (basil00): Windows kullanıcı alanı paket yakalama sürücüsü.
- **[Tauri](https://tauri.app)**: Güvenli masaüstü uygulama çatısı.
- **[StevenBlack/hosts](https://github.com/StevenBlack/hosts)**: Reklam ve izleyici engelleme listesi.
- **[Minisign](https://jedisct1.github.io/minisign/)**: Kriptografik imza doğrulama kütüphanesi.

Bu proje **GNU General Public License v3.0 only** (`GPL-3.0-only`) ile lisanslanmıştır. Detaylar için [LICENSE](../../LICENSE) ve [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md) dosyalarına bakabilirsiniz.

### 7.4. Topluluk ve Destek

- **Hata Bildirimi ve Tartışmalar:** [GitHub Issues](https://github.com/lulushuz/Vane/issues)
- **Discord İletişim:** [lulushu (Discord ID: 852103749228036136)](https://discord.com/users/852103749228036136)
- **Güvenlik Bildirimleri:** Güvenlik açıkları için [SECURITY.md](../../SECURITY.md) dosyasındaki prosedürü izleyiniz.
