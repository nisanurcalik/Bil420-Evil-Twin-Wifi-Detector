# Evil Twin Detector — BİL 420/520 Term Project

Windows dizüstü bilgisayarın kendi Wi-Fi adaptörüyle çevredeki erişim noktalarını tarayan, kullanıcının güvendiği bir ağın (SSID) taklit edildiğini **profil tabanlı** kurallarla tespit edip canlı bir dashboard'da bildiren savunma odaklı bir sistem.

Sistem üç parçadan oluşur:
- **Detection:** Güvenilen ağlar için profil tabanlı Evil Twin tespiti, canlı alarm.
- **Security Survey:** Çevredeki ağların güvenlik türlerinin (Open / WPA2 / WPA3 …) pasif olarak listelenmesi.
- **Evaluation:** Tanımlı test senaryoları ve metriklerle (detection rate, latency, false alarms/hour) başarının ölçülmesi.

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

3. **Dedup:** Alarm üretilen BSSID için aynı alarm tekrar üretilmez; `last_seen` güncellenir. Kullanıcı alarmı `acknowledge` / `mark_false_positive` / `trust_bssid` yapabilir.

### 3.3 Parametreler (config / env)
| Parametre | Başlangıç değeri | Not |
|---|---|---|
| `SCAN_INTERVAL_T` | 10 sn | Evaluation'da 5/10/20 denenecek |
| `CONFIRM_N` | 2 | 1/2/3 denenecek → latency vs. false alarm trade-off |
| `SCAN_TIMEOUT` | 5 sn | scan_complete bekleme |
| `BSSID_EXPIRE` | 5 dk | Görünmeyen BSSID'leri "aktif" listeden düşür |

Teorik tespit süresi ≈ `CONFIRM_N × SCAN_INTERVAL_T` (+ tarama süresi). Raporda ölçülen değerle karşılaştırılacak.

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
       first_seen_at, alerted_at, status ENUM(open, acked, false_positive), last_seen)
trial_events(id, scenario, event ENUM(start, hotspot_on, hotspot_off, end), at)
```

`observations` tablosu büyüyebilir; survey session'ı olmayan kayıtlara retention (örn. 24 saat) uygulanır.

---

## 5. API ve Dashboard

### 5.1 Auth
- `POST /api/auth/register`, `POST /api/auth/login`
- Şifre: **bcrypt** (cost ≥ 12); minimum uzunluk kontrolü
- Login **rate limit**: IP + username başına örn. 5 deneme / 5 dk → `429`
- **JWT**: kısa süreli (örn. 30 dk), `HS256`, secret env'den (`JWT_SECRET`), `exp`/`iat` doğrulanır; `alg` sabitlenir (`none` kabul edilmez)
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
GET    /api/survey                # security type dağılımı (§6)
POST   /api/survey/sessions       # survey session başlat/bitir
GET    /api/metrics               # scan sayısı, ort. scan süresi, alarm/saat
POST   /api/trials/events         # evaluation event işaretleme (§7)
GET    /api/health                # scanner durumu, location permission hatası vs.
WS     /ws                        # scan_update, alert, scanner_error event'leri
```

### 5.3 Dashboard
- Canlı ağ listesi (SSID grupları altında BSSID, RSSI, channel, security, LAA işareti, `auto_learned` etiketi)
- Alarm paneli (severity rengi, sebepler, ack/false-positive butonları), alarm geçmişi
- Trusted networks yönetimi
- Survey sayfası (basit bar chart)
- Evaluation için "Start trial / Hotspot ON" butonları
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

---

## 7. Evaluation (başarı ölçümü)

### 7.1 Senaryolar
| ID | Senaryo | Beklenen |
|---|---|---|
| S1 | Trusted SSID ile aynı adla **şifresiz** telefon hotspot'u | `CRITICAL` alarm |
| S2 | Aynı adla **şifreli (WPA2/WPA3-Personal)** hotspot | `HIGH` (security type + OUI/LAA farkı) |
| S3 | Kampüste dolaşma: gerçek AP'ler arasında geçiş (yeni meşru BSSID'ler) | Alarm yok, `auto_learned` artar |
| S4 (opsiyonel) | Hotspot'u kapat/aç, mesafe değiştir | Dedup çalışıyor, tekrar alarm yok |

Her S1/S2 denemesi en az 10 kez tekrarlanır; S3 için toplam en az 1 saatlik yürüyüş/sabit kayıt.

### 7.2 Metrikler
- **Detection rate** = yakalanan sahte AP / açılan sahte AP
- **Detection latency** = `alerted_at − hotspot_on_at` → median ve p95
  - `hotspot_on_at`: dashboard'daki "Hotspot ON" butonu veya `scripts/run_trial.py` ile işaretlenir
  - Ayrıca `alerted_at − first_seen_at` (sistemin kendi gecikmesi) ayrı raporlanır
- **False alarms per hour** (S3 süresince)
- **Auto-learn sayısı** (S3), ortalama scan süresi, başarısız scan oranı
- `SCAN_INTERVAL_T` × `CONFIRM_N` kombinasyonları için latency vs. false-alarm tablosu
- (Opsiyonel) Aynı senaryo `netsh` backend ile koşularak cache'in latency'ye etkisi gösterilebilir

### 7.3 Araçlar
- `scripts/run_trial.py` — senaryo başlat/bitir, event işaretle
- `scripts/eval_report.py` — DB'den metrikleri hesaplayıp CSV/Markdown tablo üretir
- `scripts/capture_fixture.py` — gerçek tarama çıktısını anonimleştirip test fixture olarak kaydeder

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
│   │   ├── profile.py        # profil çıkarma, OUI/LAA helper'ları
│   │   └── engine.py         # confirm-n, kurallar, severity, dedup
│   ├── db/                   # schema, repository fonksiyonları
│   ├── auth/                 # bcrypt, JWT, rate limiter
│   ├── api/                  # routers: auth, networks, trusted, alerts, survey, metrics, trials, ws
│   └── survey/               # aggregation
├── static/                   # dashboard (index.html, app.js, styles.css)
├── scripts/                  # run_trial.py, eval_report.py, capture_fixture.py
├── tests/
│   ├── fixtures/             # gerçek kampüs tarama çıktıları (anonimleştirilmiş), IE byte örnekleri
│   ├── test_ie_parser.py
│   ├── test_netsh_parser.py
│   ├── test_profile.py
│   ├── test_engine.py        # S1/S2/S3 senaryolarının mock versiyonları
│   └── test_auth.py
├── requirements.txt
└── README.md
```

---

## 9. Implementasyon sırası

| Faz | İş | Hedef |
|---|---|---|
| 1 | İskelet: FastAPI, config, SQLite schema, mock scanner | 21 Eki |
| 2 | `wlanapi.py` (WlanScan + notification + BssList) + `ie_parser.py` + unit testler; location permission hata yönetimi | 26 Eki (midterm haftası, hafif) |
| 3 | Detection engine (profil, confirm-n, severity, dedup) + engine testleri | 2 Kas |
| 4 | Auth (register/login, bcrypt, JWT, rate limit) + REST + WebSocket | 9 Kas |
| 5 | Dashboard (canlı liste, alarmlar, trusted yönetimi, CSP, XSS testi) | 16 Kas |
| — | **Mid-milestone review** — çalışan tespit + dashboard + ilk S1 denemesi | 19 Kas |
| 6 | Survey modülü + kampüs taraması | 24 Kas |
| 7 | Evaluation denemeleri (S1–S3), `eval_report.py`, parametre taraması | 28 Kas |
| 8 | Demo provası (telefon hotspot), rapor (8–10 sayfa) | Demo 1/3 Ara, rapor 5 Ara |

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
- OUI ve security type'ı da taklit eden saldırgan (aynı üretici donanımı / BSSID spoofing + aynı enterprise ayarı) profil kontrollerini geçebilir. Enterprise ağlarda asıl savunma istemci tarafında sertifika doğrulamasıdır — raporda tartışılacak.
- Open ağlarda security-type kontrolü anlamsızdır; tespit OUI/LAA'ya kalır.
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
