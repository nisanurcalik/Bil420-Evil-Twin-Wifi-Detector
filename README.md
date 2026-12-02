# Evil Twin Detector — BİL 420/520 Term Project

Windows dizüstü bilgisayarın kendi Wi-Fi adaptörüyle çevredeki erişim noktalarını tarayan, kullanıcının güvendiği bir ağın (SSID) taklit edildiğini **profil tabanlı** kurallarla tespit edip canlı bir dashboard'da bildiren savunma odaklı bir sistem.

Sistem üç parçadan oluşur:
- **Detection:** Güvenilen ağlar için profil tabanlı Evil Twin tespiti (yeni sahte AP'ler **ve** BSSID'si kopyalanmış AP'ler), canlı alarm. Güvenilmeyen ağlar için de profil gerektirmeyen şüphe uyarıları.
- **Security Survey:** Çevredeki ağların güvenlik türlerinin (Open / WPA2 / WPA3 …) pasif olarak listelenmesi.
- **Evaluation:** Saldırı türlerine göre tanımlı testler ve metriklerle (detection rate, latency, false alarms/hour) başarının ölçülmesi. Ölçüm araçları ürünün parçası değildir; dashboard'da evaluation'a ait bir şey yoktur (§7).

---

## 1. Mimari

```
┌────────────────────┐   BssObservation[]   ┌──────────────────────────┐
│ Scanner (wlanapi)  │ ───────────────────▶ │ Detection Engine         │
│ WlanScan → wait →  │                      │ - profile match          │
│ WlanGetNetworkBss  │                      │ - n-consecutive confirm  │
└────────────────────┘                      │ - severity scoring       │
                                            └──────────┬───────────────┘
                                                       │
                              ┌────────────────────────┼─────────────────┐
                              ▼                        ▼                 ▼
                         SQLite (DB)          FastAPI REST API     WebSocket /ws
                                                       ▲                 │
                                                       └── Dashboard ◀───┘
                                                          (HTML/JS, JWT auth)
```

Tek process: FastAPI uygulaması başlarken scanner'ı bir background task (`asyncio` + thread'de blocking WinAPI çağrıları) olarak başlatır.

**Tech stack:** Python 3.11, FastAPI, Uvicorn, SQLite (SQLAlchemy veya sade `sqlite3`), `ctypes` (wlanapi), bcrypt, PyJWT, pytest, vanilla HTML/JS.

---

## 2. Scanner

### 2.1 Akış (her `SCAN_INTERVAL_T` saniyede)
1. `WlanOpenHandle` → `WlanEnumInterfaces` (ilk Wi-Fi interface'i seç, config'den override edilebilir).
2. `WlanRegisterNotification` ile ACM notification'larına abone ol (bir kere, başlangıçta).
3. `WlanScan(handle, &guid, NULL, NULL, NULL)` → aktif tarama isteği.
4. `wlan_notification_acm_scan_complete` (veya `scan_fail`) gelene kadar bekle; timeout **~4–5 sn** (Microsoft, driver'ın taramayı 4 sn içinde bitirmesini bekler).
5. `WlanGetNetworkBssList` → her `WLAN_BSS_ENTRY` için:
   - `dot11Ssid`, `dot11Bssid`, `lRssi` (dBm), `uLinkQuality`, `ulChCenterFrequency` → channel + band
   - Information Elements (`ulIeOffset`, `ulIeSize`) → **RSN IE (ID 48)** parse edilerek AKM suite'leri (security type) çıkarılır
6. `scan_id`, `requested_at`, `completed_at` ile birlikte engine'e gönder.

> **Neden `WlanScan`:** `netsh wlan show networks` yeni tarama yapmadan önceki (cache'lenmiş) sonuçları gösterebilir; bu, tespit süresi ölçümünü bozar. Scan complete beklenerek her seferinde taze sonuç alınır; latency ölçümünde `completed_at` esas alınır.

### 2.2 Security type sınıflandırma (RSN IE'den)
| AKM suite | Sınıf |
|---|---|
| RSN IE yok, privacy bit 0 | `OPEN` |
| AKM 18 (OWE) | `OWE` (Enhanced Open) |
| AKM 2 / 6 (PSK) | `WPA2-Personal` |
| AKM 8 / 24 (SAE) | `WPA3-Personal` |
| PSK + SAE birlikte | `WPA2/WPA3-Transition` |
| AKM 1 / 5 (802.1X) | `WPA2-Enterprise` |
| AKM 12 / 13 (Suite-B) veya 802.1X + MFP required | `WPA3-Enterprise` |
| Sadece WPA IE (vendor, OUI 00:50:F2) | `WPA (legacy)` |

Ek olarak pairwise cipher (CCMP/GCMP/TKIP) ve MFP (PMF) capable/required bitleri saklanır (survey için).

### 2.3 Location permission (Windows 11)
Yeni Windows 11 sürümlerinde Wi-Fi tarama sonuçları konum verisi sayıldığı için şu açık olmalı:
`Settings → Privacy & security → Location` → **Location services** ve **Let desktop apps access your location**.
İzin yoksa API çağrıları access-denied döner. Scanner bu durumu tespit edip dashboard'da açık bir hata gösterir (sessizce boş liste dönmez).

### 2.4 Diğer backend'ler
- `SCANNER_BACKEND=netsh` → `netsh wlan show networks mode=bssid` çıktısını parse eder. Yalnızca debug ve test fixture üretmek için; cache sorunu nedeniyle latency ölçümünde kullanılmaz.
- `SCANNER_BACKEND=mock` → JSON fixture'dan senaryo oynatır (Windows olmadan geliştirme, test ve dashboard çalışması için).

---

## 3. Detection Engine

### 3.1 Trusted network profili
Hiçbir ağ otomatik güvenilir değildir; kullanıcı dashboard'dan bir SSID'yi "trust" eder. O anki görünür BSSID'lerden profil çıkarılır:
- **OUI set** (BSSID'nin ilk 3 byte'ı)
- **Security type set** (örn. `{WPA2-Enterprise}`)
- **Sibling SSIDs**: aynı fiziksel AP'den yayınlanan diğer SSID'ler (BSSID'leri yalnızca son byte/nibble'da farklı olanlar)
- **LAA policy (`allow_laa`)**: profilde locally administered BSSID var mı? Bazı kurumsal AP'ler (özellikle çoklu SSID yayınlayanlar) meşru olarak LAA BSSID kullanır; bu durumda LAA tek başına alarm sebebi olmaz.
- Görülen band'ler (2.4 / 5 / 6 GHz) — bilgi amaçlı, kural değil.

Profil yalnızca "trust" anındaki **son hatasız taramadan** çıkarılır; birkaç taramanın birleşimi bilinçli olarak kullanılmaz, çünkü az önce kapatılmış bir sahte AP önceki taramalardan profile sızabilir. Bunun bedeli, o an görünmeyen meşru bir üreticinin eksik kalmasıdır: saha testinde profil `5c:b1:2e`'yi görmedi ve uzaktaki gerçek AP `unknown_oui` (HIGH) yanlış alarmı verdi. Kullanıcı tek sebebi `unknown_oui` olan bir alarmda **"Üreticiye güven"** (`trust-oui`) diyerek OUI'yi profile ekler; aynı OUI'den yalnızca bu sebeple açık olan alarmlar da kapanır. Güvenlik türü düşük ya da LAA olan alarmlarda bu seçenek yoktur.

### 3.2 Yeni BSSID kuralı
Trusted SSID yeni bir BSSID'den görüldüğünde:
1. **Confirmation:** BSSID art arda `CONFIRM_N` taramada görülmeden karar verilmez (`pending` durumunda bekler).
2. Profil kontrolleri:

| Kontrol | Sonuç uymazsa |
|---|---|
| Security type profilde yok ve **daha zayıf** (örn. WPA2-Enterprise → Open/PSK) | `CRITICAL` |
| Security type farklı (aynı veya güçlü seviyede) | `HIGH` |
| OUI profilde yok | `HIGH` |
| BSSID locally administered (2. bit) ve profilde LAA yok | `MEDIUM` |
| Hepsi uyuyor | Alarm yok → `auto_learned` olarak eklenir (dashboard'da görünür, kullanıcı geri alabilir) |

   Birden fazla uyumsuzluk varsa en yüksek severity alınır, tüm sebepler `reasons[]` içinde saklanır.

3. **Dedup:** Alarm üretilen BSSID için ikinci alarm üretilmez; `last_seen` güncellenir. Kullanıcı alarmı `acknowledge` / `mark_false_positive` / `trust_bssid` / `trust_oui` yapabilir.
4. **Yeniden açma:** Kapatılmış alarm, aynı kayıt üzerinde yeniden açılır (`alerted_at` değişmez, ek `CONFIRM_N` beklenmez):
   - BSSID alarmdan sonra profile göre şüpheli **yeni bir güvenlik türüyle** görülürse (`reopened_security_changed`; severity gerekirse yükselir). Saha testinde onaylanan WPA2-Personal hotspot aynı MAC ile Open açılınca sessiz kalınmıştı; bu kural o boşluğu kapatır. Gerçek AP'nin BSSID'si kopyalanmışsa ve gerçek AP profile uygun türle geri dönerse alarm açılmaz.
   - **Onaylanmış** (acked) alarmın BSSID'si `ALERT_REAPPEAR_S` boyunca görünmeyip geri gelirse (`reopened_reappeared`). "Yanlış alarm" işaretlenenler bu yolla açılmaz.

### 3.3 Bilinen BSSID kuralı (BSSID kopyalama)
Gerçek saldırı araçları (hostapd, airbase-ng, WiFi Pineapple) gerçek AP'nin BSSID'sini birebir kopyalayabilir. Bu durumda OUI ve LAA kontrolleri işe yaramaz, çünkü MAC adresi zaten "bilinen" bir adrestir. Bu yüzden bilinen BSSID'ler de her taramada denetlenir:

| Kontrol | Sonuç |
|---|---|
| Bilinen BSSID, profilde olmayan ve **daha zayıf** bir güvenlik türüyle görüldü | `CRITICAL` (`bssid_clone_downgrade`) |
| Bilinen BSSID, profilde olmayan aynı/güçlü seviyede bir türle görüldü | `HIGH` (`bssid_security_changed`) |
| Aynı BSSID aynı taramada birden fazla kanalda görüldü (bilinen ya da yeni) | `HIGH` (`duplicate_bssid`) |

- Sapma da `CONFIRM_N` tur art arda görülmeden alarm üretmez; arada normale dönerse sayaç sıfırlanır.
- Aynı BSSID tek taramada birden fazla girdiyle gelirse hiçbiri ezilmez; yeni BSSID'lerde en zayıf güvenlik türü esas alınır.
- Gerçek bir AP radyosu bir BSSID'yi tek kanalda yayınlar. Windows sürücüsü aynı BSSID'yi tek girdide birleştirirse `duplicate_bssid` tetiklenmez; asıl kanıt güvenlik türü sapmasıdır. Kampüs taramalarında tekrar eden BSSID girdisi görülmedi, yani bu kural meşru AP'lerde yanlış alarm üretmiyor.

### 3.4 Güvenilmeyen ağlar için şüphe uyarısı
Kullanıcı bir ağa güvenmediyse (ör. ilk kez gidilen bir kafe, havalimanı) profil yoktur. Yine de bazı durumlar profilsiz de şüphelidir. Güvenilmeyen ve gizli olmayan her SSID için:

| Durum | Uyarı |
|---|---|
| Aynı SSID hem **şifresiz (Open)** hem şifreli yayınlanıyor | `open_and_encrypted` |
| Aynı SSID hem **Enterprise** hem Enterprise-dışı yayınlanıyor | `enterprise_and_personal` |
| Aynı BSSID aynı taramada birden fazla kanalda | `duplicate_bssid` |

- Meşru geçiş durumları uyarı üretmez (ör. WPA2-Personal + WPA3-Personal, WPA2 + Transition).
- Uyarı `CONFIRM_N` tur art arda görülünce üretilir. SSID başına tek kayıt tutulur (dedup); kapatılan uyarı tekrar açılmaz.
- Profil olmadığı için hangi AP'nin gerçek olduğu bilinemez. Uyarı, güvenlik türüne göre hangi BSSID'lerin hangi türde yayın yaptığını gösterir.
- Uyarılar ortam düzeyindedir (`ssid_warnings`); bir kullanıcının profiline bağlı değildir ve giriş yapmış her kullanıcı görür.
- Kampüs taramalarında (11 SSID, ~150 BSS) hiç yanlış uyarı üretmedi.

### 3.5 Parametreler (config / env)
| Parametre | Başlangıç değeri | Not |
|---|---|---|
| `SCAN_INTERVAL_T` | 5 sn | Saha ölçümü ve demo aynı ayarla (27 Kas'taki ilk saha testi 10 ile yapıldı). Bekleme taramadan sonra başlar; gerçek tarama ~3–4 sn sürdüğünden fiili aralık ≈ T + tarama süresi |
| `CONFIRM_N` | 2 | Gecikme ile yanlış alarm arasındaki denge; diğer değerler teorik olarak karşılaştırılır (§3.5) |
| `SCAN_TIMEOUT` | 5 sn | scan_complete bekleme |
| `BSSID_EXPIRE` | 5 dk | Görünmeyen BSSID'leri "aktif" listeden düşür |
| `ALERT_REAPPEAR_S` | 5 dk | Onaylanmış alarmın BSSID'si bu süre görünmeyip geri gelirse alarm yeniden açılır (§3.2) |

İlk görülme taraması da sayaca dahil olduğundan, ilk görülmeden alarma kadar teorik süre ≈ `(CONFIRM_N − 1) × SCAN_INTERVAL_T` + tarama süresi. Kampüs testinde (`CONFIRM_N` = 2, T = 10 sn) ölçülen 13 sn bununla uyumlu. Saldırının başlangıcından ölçülen süreye ayrıca sahte AP'nin yayına geçmesi ve sonraki taramayı bekleme (0–T) eklenir; ilk testte bu kısım ~27 sn sürdü. `CONFIRM_N` hem güvenilen ağ alarmlarına (§3.2, §3.3) hem güvenilmeyen ağ uyarılarına (§3.4) uygulanır.

---

## 4. Veri modeli (SQLite)

```
users(id, username UNIQUE, password_hash, created_at)
trusted_networks(id, user_id, ssid, ouis JSON, security_types JSON,
                 sibling_ssids JSON, allow_laa BOOL, created_at)
known_bssids(id, trusted_network_id, bssid, source ENUM(initial, auto_learned, user_trusted),
             first_seen, last_seen)
scans(id, requested_at, completed_at, backend, bss_count, error)
observations(id, scan_id, ssid, bssid, rssi, channel, band, security_type,
             cipher, pmf, is_laa, survey_session NULL)   -- survey ve evaluation için ham veri
pending_bssids(trusted_network_id, bssid, consecutive_seen, first_seen)
alerts(id, trusted_network_id, ssid, bssid, severity, reasons JSON,
       first_seen_at, alerted_at, status ENUM(open, acked, false_positive), last_seen,
       security_types JSON)                                  -- alarmlı BSSID'nin görüldüğü türler (§3.2 yeniden açma)
ssid_warnings(id, ssid UNIQUE, reasons JSON, details JSON, first_seen_at, alerted_at,
              last_seen, status ENUM(open, dismissed))        -- güvenilmeyen SSID uyarıları (§3.4)
survey_sessions(id, user_id, name, started_at, ended_at NULL)   -- ended_at NULL = aktif (en fazla bir tane)
trial_events(id, trial_id, scenario, ssid, event ENUM(start, attack_on, attack_off, end), at,
             scan_interval_t, confirm_n, detail JSON)          -- yalnızca evaluation araçları yazar (§7)
runtime_config(key, value, updated_at)                         -- çalışan sunucunun SCAN_INTERVAL_T / CONFIRM_N değeri
```

`observations` tablosu büyüyebilir; survey session'ı olmayan kayıtlara retention (örn. 24 saat) uygulanır.

---

## 5. API ve Dashboard

### 5.1 Auth
- `POST /api/auth/register`, `POST /api/auth/login`
- Şifre: **bcrypt** (cost ≥ 12); minimum uzunluk kontrolü
- Login **rate limit**: IP + username başına örn. 5 deneme / 5 dk → `429`
- **JWT**: kısa süreli (örn. 60 dk), `HS256`, secret env'den (`JWT_SECRET`), `exp`/`iat` doğrulanır; `alg` sabitlenir (`none` kabul edilmez)
- WebSocket bağlantısında token doğrulanır: ilk mesaj `{"type":"auth","token":"<jwt>"}` (query param kullanılmaz — erişim loglarına sızmasın); 5 sn içinde gelmezse `1008` ile kapatılır

### 5.2 REST endpoint'leri
```
GET    /api/networks              # SSID'ye göre gruplanmış aktif ağlar
GET    /api/auth/me               # token sahibini döndürür
GET    /api/trusted               # trusted network listesi + profilleri + known/pending BSSID'ler
POST   /api/trusted               # {ssid} → son (hatasız) taramadan profil çıkar ve kaydet
DELETE /api/trusted/{id}
DELETE /api/trusted/{id}/bssids/{bssid}  # bilinen BSSID'nin güvenini geri al (MEDIUM alarm açılır)
GET    /api/alerts?status=open|acked|false_positive|all
POST   /api/alerts/{id}/ack | /false-positive | /trust-bssid
POST   /api/alerts/{id}/trust-oui   # yalnızca tek sebebi unknown_oui olan alarm: OUI'yi profile ekle (§3.1)
GET    /api/warnings?status=open|dismissed|all   # güvenilmeyen SSID şüphe uyarıları (§3.4)
POST   /api/warnings/{id}/dismiss
GET    /api/survey?session=all|live|{id}&format=json|csv   # security type dağılımı (§6)
GET    /api/survey/sessions       # oturum listesi + aktif oturum
POST   /api/survey/sessions       # {name} → oturum başlat (aktif oturum varsa 409)
POST   /api/survey/sessions/{id}/stop
DELETE /api/survey/sessions/{id}  # oturumu sil (gözlemlerin etiketi kaldırılır)
GET    /api/metrics               # scan sayısı, ort. scan süresi, alarm/saat
GET    /api/health                # scanner durumu, location permission hatası vs.
WS     /ws                        # scan_update, alert, warning, scanner_error event'leri
```
Evaluation işaretlemesi için API endpoint'i yoktur; `scripts/run_trial.py` doğrudan veritabanına yazar (§7.3). Çalışan uygulamada evaluation'a ait bir yüzey bulunmaz.

### 5.3 Dashboard
- Canlı ağ listesi (SSID grupları altında BSSID, RSSI, channel, security, LAA işareti, `auto_learned` etiketi; uyarılı güvenilmeyen SSID'lerde "şüpheli" etiketi)
- Alarm paneli (severity rengi, sebepler, ack/false-positive butonları), alarm geçmişi
- "Şüpheli ağlar" bölümü (güvenilmeyen SSID uyarıları, hangi BSSID hangi güvenlik türünde, kapatma)
- Trusted networks yönetimi
- Survey paneli (oturum başlat/bitir, bar chart, CSV)
- Evaluation'a ait hiçbir kontrol yoktur (ürün ile test düzeneği ayrıdır, §7)
- **XSS:** SSID'ler saldırgan kontrollü veridir (32 byte'a kadar keyfi içerik) → **her zaman `textContent`** ile basılır, asla `innerHTML`. Ek olarak sıkı bir **CSP** header (`default-src 'self'`, inline script yok). Test: `<img src=x onerror=alert(1)>` adlı SSID fixture'ı.
- Non-UTF-8 / gizli (boş) SSID'ler güvenli şekilde gösterilir (`<hidden>`, hex fallback).

---

## 6. Security Survey

Amaç: Kampüsteki Wi-Fi güvenliğinin bugünkü durumunu **yalnızca pasif gözlemle** ortaya koymak (bağlanma, deauth, probe manipülasyonu yok). WPA3 birkaç yıldır standart; gerçekte ne kadar kullanıldığı ve open ağların oranı, Evil Twin riskini bağlama oturtur.

- Kampüste birkaç noktada (kütüphane, derslik binaları, yemekhane, yurt vb.) belirli süre tarama yapılır; `survey_session` etiketiyle kaydedilir.
- Unique **BSSID** ve unique **SSID** bazında ayrı ayrı sayılır (büyük kurumsal ağ sonucu ezmesin diye).
- Çıktılar:
  - Security type dağılımı: Open / OWE / WPA2-Personal / WPA2-Enterprise / WPA3-Personal / WPA3-Enterprise / Transition / legacy WPA
  - PMF required oranı, band dağılımı (2.4 / 5 / 6 GHz)
  - Open ağların oranı ve Evil Twin riski açısından yorumu (open bir ağın taklidini security-type kontrolü yakalayamaz → yalnızca OUI/LAA kalır)
- Gizlilik: Raporda BSSID'ler maskelenir (son 3 byte), kişisel hotspot SSID'leri anonimleştirilir.
- Export: `GET /api/survey?session=...&format=csv`

**Kullanım:** Dashboard'daki "Güvenlik Taraması" panelinde konum adını yazıp oturumu başlat → birkaç dakika (en az ~10 tarama) bekle → "Oturumu bitir". Oturum açıkken scanner döngüsü her taramanın gözlemlerini oturum id'siyle etiketler; etiketli gözlemler retention ile silinmez. Aynı anda tek aktif oturum olabilir (tek adaptör).

**Hesaplama ayrıntıları** (`app/survey/aggregation.py`):
- Her BSSID bir kez sayılır, en güncel gözlemi esas alınır. Hatalı taramalar dahil edilmez.
- SSID bazında temsilci security type, o SSID'nin BSSID'leri arasında en sık görülendir; eşitlikte daha zayıf olan seçilir (risk eksik gösterilmesin). Gizli SSID'ler SSID sayımına girmez.
- `session=live` oturumdan bağımsız olarak son `BSSID_EXPIRE` penceresini özetler.
- CSV: BSSID son 3 byte maskeli; telefon adı kalıbına uyan ya da tek BSSID'li + LAA + Enterprise olmayan SSID'ler `hotspot-N` olarak anonimleştirilir; `= + - @` ile başlayan SSID'ler formül enjeksiyonuna karşı `'` ile kaçışlanır.

---

## 7. Evaluation (başarı ölçümü)

Ürün genel amaçlıdır; testler ise saldırı **türlerine** göre tanımlanır. Telefon hotspot'u yalnızca bir saldırganın sahte AP'sini taklit etmenin pratik yoludur (gerçek saldırıda hostapd, WiFi Pineapple vb. kullanılır). Ölçüm araçları ürünün dışındadır: dashboard'da ve API'de evaluation'a ait bir şey yoktur.

### 7.1 Test ortamı
Testler kampüste, güvenilen ağ olarak **TOBB-ETU** ile yapılır. Gerçek taramayla doğrulanan profil:

| | Değer |
|---|---|
| Güvenlik | WPA3-Enterprise (PMF zorunlu), ~32 BSSID |
| OUI | `bc:ab:f5`, `f4:4e:05`, `5c:b1:2e`; LAA yok |
| Kardeş SSID'ler (aynı AP'ler) | `eduroam` (WPA2-Enterprise), `TOBB-ETU-MISAFIR` (**Open**) |

**Sahte AP araçları:**
- **Android telefon (birincil):** hotspot adı ayrı değiştirilebilir, şifresiz açılabilir, mobil veri kapalıyken açılabilir. Ayar: ad tam olarak `TOBB-ETU`, bant 2.4 GHz, mümkünse maksimum bağlantı 1.
- **iPhone (yedek):** hotspot adı telefonun adıdır (Ayarlar → Genel → Hakkında → Ad), şifresiz açılamaz ve mobil veri gerektirir. Şifreli olduğu için kimse bağlanamaz. Apple dışı cihazlar hotspot'u çoğu zaman yalnızca Kişisel Erişim Noktası ekranı açıkken görür; "Maksimum Uyumluluk" açık olmalı.
- Şifresiz denemelerde mobil veri kapalı tutulur: biri bağlansa bile internete çıkamaz. Her deneme yalnızca birkaç dakika sürer; test bitince ad ve güvenlik ayarı eski haline döndürülür.
- Telefonlar hotspot'ta rastgele (LAA) MAC kullanır. Hotspot'u kapatıp açınca MAC değişirse her deneme yeni bir sahte AP olur; değişmezse denemeler arasında eski alarm kaydı temizlenir (`run_trial.py`).

### 7.2 Testler
Kapsam bilinçli olarak dar tutulur: sahada yalnızca raporun ana sonuçlarını veren testler yapılır, geri kalanı birim testi ve mock senaryoyla gösterilir (raporda "simülasyonla test edildi" diye açıkça belirtilir).

| ID | Saldırı türü | Nasıl | Beklenen | Kapsam |
|---|---|---|---|---|
| T1 | Güvenlik düşürme: **şifresiz** klon | Android, güvenlik "Açık" | `CRITICAL` (downgrade + OUI + LAA) | **Saha, 10 deneme** |
| T2 | Güvenlik düşürme: **şifreli** klon (Enterprise → Personal) | Android ya da iPhone, WPA2/WPA3-Personal | `CRITICAL` (downgrade + OUI + LAA) | **Saha, 5 deneme** |
| T3 | **BSSID kopyalama** (§3.3) | Telefonlar MAC adresini değiştiremez | `CRITICAL` / `HIGH` | Birim testi + mock |
| T4 | **Yanlış alarm** | Hotspot yok; kampüste sabit oturma, aynı anda survey oturumu | Alarm/uyarı yok, `auto_learned` artar | **Saha, 1 saat** |
| T5 | **Dedup ve yeniden açma** (§3.2) | Aynı sahte AP'nin kapanıp açılması, aynı MAC ile güvenlik değişimi | Yeni alarm yok; kapatılmış alarm güvenlik değişince / uzun kesintiden sonra yeniden açılır | Birim testi + mock |
| T6 | **Ayar duyarlılığı** | Ayrı deneme yok: saha T1 (`SCAN_INTERVAL_T`=5) sonuçları, 27 Kas ilk saha testi (`SCAN_INTERVAL_T`=10) ve diğer kombinasyonlar için teorik değerle (§3.5) karşılaştırılır | Gecikme ölçüm–teori karşılaştırması | Saha T1 + 27 Kas gözlemi + teori |
| T7 | Güvenilmeyen ağ uyarısı (§3.4) | Güvenilmeyen bir Enterprise ağın adıyla şifresiz AP | `open_and_encrypted` uyarısı | Birim testi + mock |

**Saha oturumu** (tek seferde, ~2 saat, kampüste): temiz veritabanı ve tek hesapla başla, hotspot kapalıyken TOBB-ETU'ya güven → T1 ×10 → T2 ×5 → T4: `start T4` + survey oturumu, 1 saat hotspot kapalı → `end`.

**İlk saha testi (27 Kas):** T1 ve T2 birer deneme, ikisi de `CRITICAL`; ilk görülme→alarm 13 sn (`SCAN_INTERVAL_T`=10). Test iki tasarım açığını ortaya çıkardı ve ikisi de düzeltildi: onaylanmış sahte AP aynı MAC ile daha zayıf güvenlikte dönünce sessiz kalınması (§3.2 yeniden açma) ve tek taramadan çıkan profilde meşru bir üreticinin eksik kalması (§3.1 "Üreticiye güven").

### 7.3 Metrikler
- **Detection rate** = yakalanan sahte AP / açılan sahte AP (T1, T2)
- **Detection latency** = `alerted_at − attack_on_at` → median ve p95
  - `attack_on_at`: sahte AP'yi açtığın an, `scripts/run_trial.py` ile işaretlenir
  - Ayrıca `alerted_at − first_seen_at` (sistemin kendi gecikmesi) ayrı raporlanır; aradaki fark, sahte AP'nin taramada görünene kadar geçen süredir (telefonun beacon başlatması + tarama aralığı)
  - İlk görülme→alarm, teorik değer ≈ `(CONFIRM_N − 1) × SCAN_INTERVAL_T` (+ tarama süresi) ile karşılaştırılır (§3.5)
- **False alarms per hour** (T4 süresince, alarm + uyarı ayrı ayrı)
- **Auto-learn sayısı** (T4), ortalama scan süresi, başarısız scan oranı
- T6: ölçülen ayarın (`SCAN_INTERVAL_T` = 5) gecikmesi; 27 Kas'taki `SCAN_INTERVAL_T` = 10 gözlemi ve diğer kombinasyonlar için teorik değerle birlikte
- (Opsiyonel) Aynı test `netsh` backend ile koşularak cache'in latency'ye etkisi gösterilebilir

### 7.4 Araçlar (ürünün dışında)
- `scripts/run_trial.py` — deneme oturumu (`start` … `end`) ve içindeki saldırı denemeleri (`attack_on` / `attack_off`). Sunucunun gerçek `SCAN_INTERVAL_T` ve `CONFIRM_N` değerini `runtime_config`'ten okuyup oturuma kaydeder (T6 için; script başka pencerede çalışsa da doğru değer). `attack_off` anında yakalanan alarmı `detail`'e kopyalar ve varsayılan olarak sahte AP'nin alarm kaydını siler: telefon aynı rastgele MAC'i tekrar kullanırsa dedup sonraki denemeyi engellemesin (`--keep` ile silinmez). Temizlenmemiş eski alarm yüzünden alarm gelmeyen deneme "geçersiz" işaretlenir ve orana katılmaz; sahte AP kapalıyken `clear` SSID'deki duran alarm kayıtlarını siler (ör. sahte AP deneme başlamadan görünüp alarm açtırdıysa). Doğrudan veritabanına yazar, API kullanmaz.
- `scripts/eval_report.py` — Markdown rapor + `attempts.csv` / `windows.csv`: senaryo başına detection rate ve iki gecikme (median / nearest-rank p95), T4 oturumlarında alarm/sa ve uyarı/sa, auto-learn, tarama istatistikleri, T6 tablosu. Bir denemenin sahte AP alarmı = pencerede açılan en erken `CRITICAL` (yoksa en erken alarm); aynı penceredeki diğer alarmlar "ek alarm" olarak ayrıca listelenir.

**Sahada kullanım** (sunucu ayrı pencerede `wlanapi` ile çalışırken, proje kökünde):

```powershell
.venv\Scripts\python.exe -m scripts.run_trial start T1     # T2, T4, T6 …; --ssid varsayılan TOBB-ETU
.venv\Scripts\python.exe -m scripts.run_trial attempt      # Enter: sahte AP açıldı → alarm canlı beklenir → Enter: kapandı
#   … attempt'i tekrarla (T1: 10, T2: 5)
.venv\Scripts\python.exe -m scripts.run_trial end
.venv\Scripts\python.exe -m scripts.run_trial status
.venv\Scripts\python.exe -m scripts.eval_report --out eval_out
```

T4: `start T4` → hotspot olmadan 1 saat otur → `end`. T6 ayrı oturum gerektirmez (§7.2).
- `scripts/capture_fixture.py` (opsiyonel) — gerçek tarama çıktısını anonimleştirip test fixture olarak kaydeder

---

## 8. Proje yapısı

```
evil-twin-detector/
├── app/
│   ├── main.py               # FastAPI app, lifespan'da scanner başlatma
│   ├── config.py             # env / .env (SCAN_INTERVAL_T, CONFIRM_N, JWT_SECRET...)
│   ├── scanner/
│   │   ├── base.py           # Scanner interface, BssObservation dataclass
│   │   ├── wlanapi.py        # ctypes: WlanOpenHandle, WlanScan, notifications, BssList
│   │   ├── ie_parser.py      # RSN / WPA IE parse → security type, cipher, PMF
│   │   ├── netsh.py          # netsh çıktı parser'ı (debug/fixture)
│   │   └── mock.py           # fixture replay
│   ├── detection/
│   │   ├── profile.py        # profil çıkarma, OUI/LAA helper'ları, kural fonksiyonları (§3.2–3.4)
│   │   └── engine.py         # confirm-n, kurallar, severity, dedup, güvenilmeyen SSID uyarıları
│   ├── db/                   # schema, repository fonksiyonları
│   ├── auth/                 # bcrypt, JWT, rate limiter
│   ├── api/                  # routers: auth, networks, trusted, alerts, warnings, survey, metrics, ws
│   └── survey/               # aggregation
├── static/                   # dashboard (index.html, app.js, styles.css)
├── scripts/                  # run_trial.py, eval_report.py, trial_db.py (ortak DB işlemleri), capture_fixture.py
├── tests/
│   ├── fixtures/             # gerçek kampüs tarama çıktıları (anonimleştirilmiş), IE byte örnekleri
│   ├── test_ie_parser.py
│   ├── test_netsh_parser.py
│   ├── test_profile.py
│   ├── test_engine.py        # T1–T5 + BSSID kopyalama (T3) + güvenilmeyen SSID uyarıları
│   ├── test_api.py           # REST + WebSocket entegrasyon
│   ├── test_survey.py
│   ├── test_auth.py
│   └── test_evaluation.py    # run_trial / eval_report: deneme akışı, metrikler, migration
├── requirements.txt
└── README.md
```

---

## 9. Implementasyon sırası

| Faz | İş | Hedef | Durum |
|---|---|---|---|
| 1 | İskelet: FastAPI, config, SQLite schema, mock scanner | 21 Eki | ✓ |
| 2 | `wlanapi.py` (WlanScan + notification + BssList) + `ie_parser.py` + unit testler; location permission hata yönetimi | 26 Eki | ✓ |
| 3 | Detection engine (profil, confirm-n, severity, dedup) + engine testleri | 2 Kas | ✓ |
| 4 | Auth (register/login, bcrypt, JWT, rate limit) + REST + WebSocket | 9 Kas | ✓ |
| 5 | Dashboard (canlı liste, alarmlar, trusted yönetimi, CSP, XSS testi) | 16 Kas | ✓ |
| 6 | Survey modülü (oturum, aggregation, CSV, dashboard paneli) | 24 Kas | ✓ kod; kampüs taraması yapılacak |
| 6b | Plan revizyonu: BSSID kopyalama kuralı (§3.3), güvenilmeyen SSID uyarıları (§3.4), testlerin saldırı türlerine göre yeniden tanımlanması (§7) | 26 Kas | ✓ |
| 7 | Evaluation araçları (`run_trial.py`, `eval_report.py`) + saha oturumu (T1 ×10, T2 ×5, T4 1 saat) | 29 Kas | ✓ araçlar; saha oturumu yapılacak |
| 8 | Demo (prova demo sabahı), rapor (8–10 sayfa) | Demo 3 Ara, rapor 5 Ara | |

### 9.1 Demo planı (3 Aralık, 4 dk gösterim + 1 dk soru)
Demoda tek bir ana canlı test yapılır (T1), süre kalırsa kısa bir ikinci test. Ayar: varsayılanlar (`SCAN_INTERVAL_T`=5, `CONFIRM_N`=2), ek ayar gerekmez; sahada ölçülen sistemle demodaki aynıdır. Beklenen: hotspot açıldıktan ~25–35 sn sonra `CRITICAL`. Sistemin kendi payı ≈ (`CONFIRM_N` − 1) × T + tarama süresi ≈ 8–9 sn; kalanı telefonun hotspot'u yayına alması (ilk saha testinde ~27 sn).

**Demo sabahı hazırlık** (demo salonunda, ~15 dk):
1. Temiz veritabanı, tek hesap. Hotspot kapalıyken TOBB-ETU'ya güven.
2. ~5 dk bekle; `unknown_oui` (HIGH) yanlış alarmı çıkarsa "Üreticiye güven" de (demo sırasında beklenmedik alarm olmasın).
3. Prova: hotspot'u bir kez aç, `CRITICAL`'ın geldiğini gör, kapat.
4. `run_trial clear --ssid TOBB-ETU`: telefon aynı rastgele MAC'i kullanır; provadan kalan alarm demoda yeni alarmı engeller.
5. Hotspot kapalı ve hazır (ad `TOBB-ETU`, güvenlik Açık, 2.4 GHz, mobil veri kapalı); dashboard açık, Ctrl+F5 ile yenilenmiş.

| Süre | İçerik |
|---|---|
| 0:00–0:40 | Problem: Evil Twin nedir, neden tehlikeli (MITM, kimlik bilgisi çalma); yaklaşım: pasif tarama + güvenilen ağ profili |
| 0:40–1:20 | Dashboard turu: aktif ağlar, TOBB-ETU profili (WPA3-Enterprise, OUI'ler, kardeş SSID'ler) |
| 1:20–2:40 | **Ana test (T1):** şifresiz `TOBB-ETU` hotspot'unu aç → beklerken kuralları anlat (profil, `CONFIRM_N` onayı) → `CRITICAL` bildirimi; üç sebep: güvenlik düşürme, bilinmeyen üretici, rastgele MAC |
| 2:40–3:30 | **İkinci test (süre kalırsa):** alarmı onayla → aynı hotspot'u WPA2 ile yeniden aç → "alarm yeniden açıldı". Hikâye: ilk saha testinde onaylanmış sahte AP aynı MAC ile geri dönünce sistem sessiz kalıyordu; gerçek ortamda bulduk ve düzelttik. Süre yoksa bu bir cümleyle anlatılır. |
| 3:30–4:00 | Saha sonuçları (tespit oranı, gecikme, yanlış alarm/saat) ve sınırlamalar |

**Yedek:** Android yoksa iPhone ile şifreli `TOBB-ETU` (yine `CRITICAL`). Hotspot listede görünmüyorsa: ad birebir `TOBB-ETU` mu, bant 2.4 GHz mi. Canlı tarama çalışmazsa `SCANNER_BACKEND=mock` ile aynı akış ya da önceden çekilmiş kısa video.

---

## 10. Kurulum (Windows)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
# Location permission açık olmalı (bkz. §2.3)
$env:JWT_SECRET="..."         # veya .env
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Dashboard: `http://127.0.0.1:8000` — yalnızca localhost'a bind edilir.

Windows dışı geliştirme: `SCANNER_BACKEND=mock`.

---

## 11. Kapsam dışı ve sınırlamalar
- **Aktif savunma yok** (deauth, bağlantı engelleme vs.); sistem yalnızca tespit ve bildirim yapar.
- **Deauth saldırısı tespiti yok:** Windows'ta monitor mode olmadığı için yönetim çerçeveleri (deauth/disassoc) görülemez.
- **Karma / probe yanıtlama saldırıları** (istemcinin aradığı her SSID'ye yanıt veren AP) pasif taramayla güvenilir şekilde ayırt edilemez.
- BSSID'yi **ve** güvenlik türünü birebir kopyalayan saldırgan (ör. kendi RADIUS'uyla sahte WPA3-Enterprise) yalnızca `duplicate_bssid` ile yakalanabilir; sürücü aynı BSSID'yi tek girdide birleştirirse hiç yakalanamaz. Yeni BSSID'li ama aynı üretici donanımı + aynı Enterprise ayarlı bir AP de profil kontrollerini geçer. Enterprise ağlarda asıl savunma istemci tarafında sertifika doğrulamasıdır — raporda tartışılacak.
- Open ağlarda security-type kontrolü anlamsızdır; tespit OUI/LAA'ya kalır. Kampüste `TOBB-ETU-MISAFIR` bunun somut örneğidir.
- Güvenilmeyen ağ uyarısı (§3.4) yalnızca kategorik güvenlik farkını görür; Open bir ağın Open taklidi ya da aynı türde şifreli taklit uyarı üretmez.
- Tek adaptör, tek konum: sinyal gücü / konum tabanlı (RSSI anomaly) tespit kapsam dışı (future work).
- Windows'a bağımlı (wlanapi); Linux için `iw`/nl80211 backend future work.

## 12. Ders içeriğiyle bağlantı
- **Day 2:** STRIDE (Spoofing — sahte AP), MITRE ATT&CK **T1557** (Adversary-in-the-Middle)
- **Day 3:** SSID/BSSID, OUI, kanallar, Wi-Fi security types
- **Day 4–5:** Enterprise Wi-Fi'da sertifika doğrulamanın rolü (sınırlamalar bölümü)
- **Day 6–7:** bcrypt, rate limiting, JWT best practices
- **Day 10:** SSID'nin güvenilmeyen input olması, output encoding, CSP
- **Day 16:** Profil tabanlı detection rule, false positive / alert fatigue, detection quality metrics
- **Day 17:** Survey bulgusunun risk bağlamı
