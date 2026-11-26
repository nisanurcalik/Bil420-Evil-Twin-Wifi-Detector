"""Trusted network profili ve BSSID/OUI/LAA yardımcıları (README §3.1).

Profil, kullanıcı bir SSID'yi "trust" ettiği anda görünür BSSID'lerden çıkarılır:
OUI kümesi, security type kümesi, sibling SSID'ler, LAA politikası ve band'ler.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

# README §3.2 severity seviyeleri (yüksekten düşüğe)
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
_SEVERITY_ORDER = {SEVERITY_MEDIUM: 1, SEVERITY_HIGH: 2, SEVERITY_CRITICAL: 3}


def max_severity(severities: Iterable[str]) -> str | None:
    """En yüksek severity'yi döndürür; liste boşsa None."""
    return max(severities, key=_SEVERITY_ORDER.__getitem__, default=None)


# Security type güç sıralaması (Evil Twin bağlamında): yüksek = daha güçlü.
# Enterprise > Personal çünkü Personal'da parolayı bilen herkes AP'yi taklit
# edebilir; Enterprise'da (sertifika doğrulanıyorsa) bu mümkün değildir.
# Transition modu PSK'ya düşürülebildiği için WPA2-Personal ile aynı seviyededir.
SECURITY_RANK: dict[str, int] = {
    "OPEN": 0,
    "WEP": 1,
    "WPA (legacy)": 1,
    "OWE": 1,
    "RSN-UNKNOWN": 1,
    "WPA2-Personal": 2,
    "WPA2/WPA3-Transition": 2,
    "WPA3-Personal": 3,
    "WPA2-Enterprise": 4,
    "WPA3-Enterprise": 5,
}


def security_rank(security_type: str | None) -> int:
    """Bilinmeyen tipler en zayıf (0) kabul edilir — temkinli varsayım."""
    return SECURITY_RANK.get(security_type or "", 0)


def _octets(bssid: str) -> list[int]:
    return [int(x, 16) for x in bssid.lower().split(":")]


def oui_of(bssid: str) -> str:
    """BSSID'nin ilk 3 byte'ını (OUI) döndürür. Girdi 'aa:bb:cc:dd:ee:ff'."""
    return ":".join(bssid.lower().split(":")[:3])


def is_laa(bssid: str) -> bool:
    """BSSID locally administered mı? İlk oktetin 2. biti (0x02) set ise evet."""
    first_octet = int(bssid.split(":")[0], 16)
    return bool(first_octet & 0x02)


def same_radio(a: str, b: str) -> bool:
    """İki BSSID aynı fiziksel AP'den mi yayınlanıyor (README §3.1 sibling)?

    Çoklu SSID yayınlayan AP'ler BSSID'yi son byte'ta (çoğunlukla son nibble'da)
    değiştirir; bazı üreticiler ek olarak ilk oktetin LAA bitini set eder.
    Kural: 2.–5. oktetler aynı ve ilk oktet LAA biti hariç aynı.
    """
    if a.lower() == b.lower():
        return False
    oa, ob = _octets(a), _octets(b)
    return oa[1:5] == ob[1:5] and (oa[0] & ~0x02) == (ob[0] & ~0x02)


@dataclass(slots=True)
class TrustedProfile:
    """Bir SSID için güvenilir profil (README §3.1)."""

    ssid: str
    ouis: set[str] = field(default_factory=set)
    security_types: set[str] = field(default_factory=set)
    sibling_ssids: set[str] = field(default_factory=set)
    allow_laa: bool = False
    bands: set[str] = field(default_factory=set)
    bssids: set[str] = field(default_factory=set)  # profil anındaki BSSID'ler (initial)

    @property
    def min_security_rank(self) -> int:
        if not self.security_types:
            return 0
        return min(security_rank(s) for s in self.security_types)


def build_profile(ssid: str, observations: Iterable) -> TrustedProfile:
    """Görünür BSSID'lerden trusted profili çıkarır (README §3.1).

    `observations`: BssObservation ya da aynı alanlara sahip (ssid, bssid,
    security_type, band) nesneler / dict benzeri satırlar. Tüm görünür ağlar
    verilmelidir (sibling tespiti için diğer SSID'ler de gerekir).
    """
    obs = [_as_dict(o) for o in observations]
    own = [o for o in obs if o["ssid"] == ssid]
    if not own:
        raise ValueError(f"SSID görünmüyor: {ssid!r}")

    profile = TrustedProfile(ssid=ssid)
    for o in own:
        bssid = o["bssid"].lower()
        profile.bssids.add(bssid)
        profile.ouis.add(oui_of(bssid))
        if o["security_type"]:
            profile.security_types.add(o["security_type"])
        if o["band"]:
            profile.bands.add(str(o["band"]))
        if is_laa(bssid):
            profile.allow_laa = True

    for o in obs:
        if o["ssid"] in ("", None, ssid):
            continue
        if any(same_radio(o["bssid"], b) for b in profile.bssids):
            profile.sibling_ssids.add(o["ssid"])
    return profile


def _as_dict(o) -> dict:
    if isinstance(o, dict):
        return o
    keys = ("ssid", "bssid", "security_type", "band")
    try:  # sqlite3.Row
        return {k: o[k] for k in keys}
    except (TypeError, IndexError, KeyError):
        return {k: getattr(o, k) for k in keys}


def check_new_bssid(profile: TrustedProfile, bssid: str, security_type: str) -> tuple[str | None, list[str]]:
    """Yeni BSSID'yi profile göre değerlendirir (README §3.2 tablo).

    Döner: (severity | None, reasons). severity None → profil uyuyor (auto-learn).
    """
    reasons: list[str] = []
    severities: list[str] = []

    if security_type not in profile.security_types:
        if security_rank(security_type) < profile.min_security_rank:
            severities.append(SEVERITY_CRITICAL)
            reasons.append(
                f"security_downgrade: {security_type} profildeki "
                f"{sorted(profile.security_types)} tiplerinden daha zayıf"
            )
        else:
            severities.append(SEVERITY_HIGH)
            reasons.append(
                f"security_mismatch: {security_type} profilde yok "
                f"({sorted(profile.security_types)})"
            )

    oui = oui_of(bssid)
    if oui not in profile.ouis:
        severities.append(SEVERITY_HIGH)
        reasons.append(f"unknown_oui: {oui} profilde yok ({sorted(profile.ouis)})")

    if is_laa(bssid) and not profile.allow_laa:
        severities.append(SEVERITY_MEDIUM)
        reasons.append("laa_bssid: locally administered BSSID, profilde LAA yok")

    return max_severity(severities), reasons


def duplicate_bssid_reason(channels: set) -> str | None:
    """Aynı BSSID aynı taramada birden fazla kanalda → kopyalanmış BSSID belirtisi.

    Gerçek bir AP radyosu bir BSSID'yi tek kanalda yayınlar. (Sürücü aynı BSSID'yi
    tek girdide birleştirirse bu kural tetiklenmez; asıl kanıt güvenlik türüdür.)
    """
    chans = sorted(c for c in channels if c is not None)
    if len(chans) > 1:
        return (f"duplicate_bssid: aynı BSSID aynı taramada {len(chans)} farklı kanalda "
                f"({', '.join(map(str, chans))}) — BSSID kopyalanmış olabilir")
    return None


def check_known_bssid(
    profile: TrustedProfile, security_types: set[str], channels: set
) -> tuple[str | None, list[str]]:
    """Bilinen (güvenilen) bir BSSID'yi denetler — BSSID kopyalama (README §3.3).

    Saldırgan gerçek AP'nin BSSID'sini birebir kopyalayabilir; bu durumda OUI/LAA
    kontrolü işe yaramaz. Ele veren şey güvenlik türünün profilden sapmasıdır.
    """
    reasons: list[str] = []
    severities: list[str] = []
    for sec in sorted(security_types - profile.security_types):
        if security_rank(sec) < profile.min_security_rank:
            severities.append(SEVERITY_CRITICAL)
            reasons.append(
                f"bssid_clone_downgrade: bilinen BSSID {sec} ile görüldü, profil "
                f"{sorted(profile.security_types)} — BSSID kopyalanmış olabilir"
            )
        else:
            severities.append(SEVERITY_HIGH)
            reasons.append(
                f"bssid_security_changed: bilinen BSSID {sec} ile görüldü, profil "
                f"{sorted(profile.security_types)}"
            )
    dup = duplicate_bssid_reason(channels)
    if dup:
        severities.append(SEVERITY_HIGH)
        reasons.append(dup)
    return max_severity(severities), reasons


def security_conflict_reason(security_types: set[str]) -> str | None:
    """Güvenilmeyen bir SSID'nin aynı anda kategorik olarak farklı güvenlikle
    yayınlanması (README §3.4): Open + şifreli ya da Enterprise + Enterprise-dışı.

    WPA2-Personal + WPA3-Personal gibi meşru geçiş durumları uyarı üretmez.
    """
    types = {t for t in security_types if t}
    if len(types) < 2:
        return None
    ranks = [security_rank(t) for t in types]
    has_open = "OPEN" in types and max(ranks) > 0
    enterprise = [t for t in types if "Enterprise" in t]
    has_ent_mix = bool(enterprise) and len(enterprise) < len(types)
    if has_open:
        return (f"open_and_encrypted: aynı SSID hem şifresiz hem şifreli yayınlanıyor "
                f"({', '.join(sorted(types))})")
    if has_ent_mix:
        return (f"enterprise_and_personal: aynı SSID hem Enterprise hem Enterprise-dışı "
                f"yayınlanıyor ({', '.join(sorted(types))})")
    return None


def check_untrusted_ssid(bssids: dict[str, list]) -> tuple[list[str], dict[str, list[str]]]:
    """Güvenilmeyen SSID için profil gerektirmeyen şüphe kontrolleri (README §3.4).

    `bssids`: BSSID → bu taramadaki gözlemler. Döner: (reasons, {security_type: [bssid]}).
    """
    by_type: dict[str, set[str]] = {}
    reasons: list[str] = []
    for bssid, group in sorted(bssids.items()):
        for o in group:
            by_type.setdefault(o.security_type or "UNKNOWN", set()).add(bssid)
        dup = duplicate_bssid_reason({o.channel for o in group})
        if dup:
            reasons.append(f"{dup} [{bssid}]")
    conflict = security_conflict_reason(set(by_type))
    if conflict:
        reasons.insert(0, conflict)
    return reasons, {t: sorted(b) for t, b in sorted(by_type.items())}
