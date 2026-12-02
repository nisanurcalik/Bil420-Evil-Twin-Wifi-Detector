# Evil Twin Detector

Windows dizüstü bilgisayarın kendi Wi-Fi kartıyla çevredeki erişim noktalarını (AP) tarayan ve güvenilen bir ağın sahte bir AP tarafından taklit edildiğini (Evil Twin) tespit eden savunma amaçlı bir sistem. Ek donanım gerektirmez, ağa bağlanmaz; yalnızca pasif tarama yapar ve şüpheli durumları canlı bir web paneline alarm olarak iletir.

BİL 420/520 dönem projesi.

## Özellikler

- **Profil tabanlı tespit:** Kullanıcının güvendiği ağ için üretici kodu (OUI), güvenlik türü ve rastgele MAC kullanımından bir profil çıkarılır; yeni görülen AP'ler bu profille karşılaştırılır.
- **BSSID kopyalama tespiti:** Bilinen bir MAC adresi daha zayıf bir güvenlik türüyle ya da aynı anda iki kanalda görülürse alarm üretilir.
- **Güvenilmeyen ağ uyarıları:** Profili olmayan bir ağ adı hem şifresiz hem şifreli (ya da hem Enterprise hem Personal) yayınlanıyorsa uyarı verilir.
- **Canlı panel:** Ağ listesi, gerekçeli alarmlar ve uyarılar WebSocket üzerinden anında gelir.
- **Güvenlik taraması (survey):** Çevredeki ağların güvenlik türü dağılımı pasif olarak çıkarılır, CSV olarak dışa aktarılabilir.

## Nasıl çalışır

```
Tarayıcı (wlanapi) ──▶ Tespit motoru ──▶ SQLite
                             │
                             ▼
                FastAPI (REST + WebSocket) ──▶ Panel (HTML/JS)
```

Uygulama tek bir süreç olarak çalışır. Tarayıcı Windows Native Wi-Fi API'si ile tarama ister, taramanın bittiği bildirimi beklenir ve sonuçlar ancak ondan sonra okunur. Böylece `netsh`'in eski (önbellekteki) sonuçları gösterme sorunu yaşanmaz. Güvenlik türü, AP'nin yayınladığı RSN bilgi alanından çıkarılır.

**Tespit kuralları.** Güvenilen ağ yeni bir BSSID'den görüldüğünde, AP art arda `CONFIRM_N` taramada görünmeden karar verilmez. Ardından:

| Durum | Önem |
|---|---|
| Güvenlik türü profildekinden zayıf (ör. WPA3-Enterprise → şifresiz) | `CRITICAL` |
| Güvenlik türü farklı ama daha zayıf değil | `HIGH` |
| Üretici (OUI) profilde yok | `HIGH` |
| MAC rastgele (yerel atanmış), profilde ise rastgele MAC yok | `MEDIUM` |
| Her şey uyuyor | Alarm yok, AP profile otomatik eklenir |

Birden fazla kural sağlanırsa en yüksek önem alınır ve tüm sebepler alarmda gösterilir. Aynı AP için ikinci alarm üretilmez; ancak kapatılmış bir alarm, AP şüpheli yeni bir güvenlik türüyle ya da uzun bir aradan sonra yeniden görülürse tekrar açılır.

Profil yalnızca güvenme anındaki tek taramadan çıkarılır; o an görünmeyen meşru bir üretici için panelde **"Üreticiye güven"** seçeneği vardır (yalnızca tek sebebi bilinmeyen üretici olan alarmlarda).

## Kurulum

Gereksinimler: Windows 10/11, Python 3.11+, Wi-Fi adaptörü.

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

`.env` içinde **mutlaka** güçlü ve rastgele bir `JWT_SECRET` belirleyin; varsayılan değerle sunucu yalnızca uyarı verir:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Windows 11'de tarama sonuçları konum verisi sayılır: **Ayarlar → Gizlilik ve güvenlik → Konum** altında *Konum hizmetleri* ve *Masaüstü uygulamalarının konumunuza erişmesine izin ver* açık olmalıdır. İzin yoksa panelde hata gösterilir.

Çalıştırma:

```powershell
$env:SCANNER_BACKEND="wlanapi"   # veya .env içinde
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Panel: `http://127.0.0.1:8000`. Sunucuyu yalnızca `127.0.0.1`'e bağlayın. İlk hesabı oluşturduktan sonra `ALLOW_REGISTRATION=false` yapılması önerilir.

Windows olmadan geliştirme için `SCANNER_BACKEND=mock` kayıtlı bir tarama dosyasını oynatır.

## Yapılandırma

Tüm ayarlar ortam değişkeni ya da `.env` ile verilir (bkz. [.env.example](.env.example)).

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `SCANNER_BACKEND` | `mock` | `wlanapi` (gerçek tarama), `netsh` (yalnızca hata ayıklama), `mock` |
| `SCAN_INTERVAL_T` | 5 | Taramalar arası bekleme (sn) |
| `CONFIRM_N` | 2 | Karar için gereken art arda tarama sayısı |
| `SCAN_TIMEOUT` | 5 | Tarama tamamlanma bekleme süresi (sn) |
| `BSSID_EXPIRE` | 300 | Görünmeyen AP'nin aktif listeden düşme süresi (sn) |
| `ALERT_REAPPEAR_S` | 300 | Onaylanmış alarmın yeniden açılması için gereken görünmeme süresi (sn) |
| `JWT_SECRET` | — | Oturum imzalama anahtarı, **zorunlu olarak değiştirilmeli** |
| `JWT_TTL_MIN` | 60 | Oturum süresi (dk) |
| `ALLOW_REGISTRATION` | `true` | Yeni hesap açılabilir mi |
| `DB_PATH` | `evil_twin.db` | SQLite dosyası |

İlk görülmeden alarma kadar geçen süre yaklaşık `(CONFIRM_N − 1) × SCAN_INTERVAL_T + tarama süresi` kadardır.

## Güvenlik önlemleri

- Ağ adları saldırgan kontrollü veridir; panelde her zaman düz metin (`textContent`) olarak basılır ve sıkı bir Content Security Policy uygulanır.
- Parolalar bcrypt ile saklanır; giriş denemeleri hız sınırına tabidir.
- Oturumlar kısa süreli JWT ile yönetilir; algoritma sabittir. WebSocket'te token URL'de değil ilk mesajda gönderilir.
- CSV dışa aktarımında BSSID'ler maskelenir, kişisel hotspot adları anonimleştirilir ve formül enjeksiyonuna karşı kaçışlama yapılır.

## Testler

```powershell
python -m pytest -q
```

Ayrıştırıcılar, tespit motoru, API, kimlik doğrulama, panel, survey ve ölçüm araçları otomatik testlerle doğrulanır.

## Ölçüm araçları

Başarı ölçümü ürünün parçası değildir; panelde ya da API'de karşılığı yoktur. `scripts/` altındaki araçlar doğrudan veritabanıyla çalışır:

- `run_trial.py`: Deneme oturumu açar ve her saldırı denemesinde sahte AP'nin açılış/kapanış anını kaydeder.
- `eval_report.py`: Tespit oranı, gecikme (medyan / p95) ve saatlik yanlış alarm sayısını içeren rapor ile CSV dosyaları üretir.

```powershell
python -m scripts.run_trial start T1 --ssid <SSID>
python -m scripts.run_trial attempt   # Enter: sahte AP açıldı … Enter: kapandı
python -m scripts.run_trial end
python -m scripts.eval_report --out eval_out
```

## Sonuçlar

Kampüste, telefon hotspot'u sahte AP olarak kullanılarak yapılan saha testlerinde:

- 15 denemenin tamamı (10 şifresiz, 5 WPA2) `CRITICAL` alarmla tespit edildi.
- Sahte AP'nin taramada ilk görülmesinden alarma kadar geçen süre ortalama 7,0 sn oldu.
- Saldırı olmayan 853 taramada (bir saatlik ayrı ölçüm dahil) hiç yanlış alarm görülmedi.

Ayrıntılar proje raporundadır.

## Proje yapısı

```
app/
  scanner/     wlanapi, netsh ve mock tarayıcılar, RSN bilgi alanı ayrıştırıcı
  detection/   profil çıkarma ve tespit motoru
  api/         REST ve WebSocket uç noktaları
  auth/        bcrypt, JWT, hız sınırı
  db/          SQLite şeması ve veri erişimi
  survey/      güvenlik türü dağılımı
static/        panel (HTML/JS/CSS)
scripts/       ölçüm araçları
tests/         otomatik testler ve test verileri
```

## Sınırlamalar

- Sistem yalnızca tespit eder, saldırıyı engellemez.
- Windows'ta monitor mode olmadığından deauthentication gibi yönetim çerçevesi saldırıları görülemez; kod Windows'a bağımlıdır.
- Gerçek AP ile aynı üreticinin donanımını ve aynı güvenlik ayarlarını kullanan bir saldırgan profil kontrollerini geçebilir. Enterprise ağlarda asıl savunma, istemcinin sunucu sertifikasını doğrulamasıdır.
- Şifresiz ağların taklidinde güvenlik türü kontrolü işe yaramaz; tespit üretici ve rastgele MAC kontrollerine kalır.
