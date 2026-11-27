// Dashboard mantığı. GÜVENLİK: SSID'ler saldırgan kontrollü veridir (README §5.3).
// Her zaman textContent ile basılır; HTML string'i DOM'a asla yazılmaz.

"use strict";

const POLL_MS = 15000;          // WebSocket yoksa / koparsa yedek yenileme
const TOKEN_KEY = "etd_token";
const USER_KEY = "etd_user";

const state = {
  token: null,
  username: null,
  ws: null,
  wsRetry: 0,
  pollTimer: null,
  registerMode: false,
  openDetails: new Set(),   // yenilemede açık kalan "bilinen BSSID" panelleri
  surveySel: "all",         // survey kapsamı: all | live | <oturum id>
  surveyOptsKey: "",        // select seçenekleri değişmediyse yeniden kurulmaz
  surveyData: null,
};

// ------------------------------------------------------------------ DOM yardımcıları

const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text; // XSS-safe
  if (cls) node.className = cls;
  return node;
}

function button(label, cls, onClick) {
  const b = el("button", label, "btn " + (cls || ""));
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function displaySsid(ssid) {
  // Gizli / boş SSID ve kontrol karakterleri güvenli gösterim (README §5.3).
  if (ssid === null || ssid === undefined || ssid === "") return "<hidden>";
  // Kontrol karakterlerini \xNN olarak göster (görünmez karakterle taklit zorlaşsın).
  return ssid.replace(/[\u0000-\u001f\u007f-\u009f]/g, (c) =>
    "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0")
  );
}

function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString("tr-TR");
}

function tag(text, cls) {
  return el("span", text, "tag " + (cls || ""));
}

// ------------------------------------------------------------------ Uygulama içi bildirim + onay

// Toast: sağ üstte uygulama içi bildirim. sticky=true ise kullanıcı kapatana kadar kalır.
function toast({ kind = "info", title, body, sticky = false, actionLabel, onAction }) {
  const box = el("div", null, "toast " + kind);
  box.setAttribute("role", kind === "err" || kind.startsWith("sev-") ? "alert" : "status");
  const text = el("div", null, "toast-text");
  text.appendChild(el("strong", title));
  if (body) text.appendChild(el("span", body));
  box.appendChild(text);

  const dismiss = () => {
    box.classList.add("leaving");
    setTimeout(() => box.remove(), 200);
  };
  const actions = el("div", null, "toast-actions");
  if (actionLabel && onAction) {
    actions.appendChild(button(actionLabel, "small", () => { onAction(); dismiss(); }));
  }
  const close = button("×", "small close", dismiss);
  close.setAttribute("aria-label", "Kapat");
  actions.appendChild(close);
  box.appendChild(actions);

  $("toasts").appendChild(box);
  if (!sticky) setTimeout(dismiss, 4000);
}

// Onay penceresi (window.confirm yerine). Promise<boolean> döner.
function confirmDialog({ title, message, okLabel = "Tamam", cancelLabel = "Vazgeç", danger = false }) {
  const dlg = $("confirm-dialog");
  const ok = $("confirm-ok");
  const cancel = $("confirm-cancel");
  $("confirm-title").textContent = title;
  $("confirm-message").textContent = message;
  ok.textContent = okLabel;
  ok.className = "btn " + (danger ? "danger-solid" : "primary");
  cancel.textContent = cancelLabel;

  return new Promise((resolve) => {
    const finish = (result) => {
      ok.removeEventListener("click", onOk);
      cancel.removeEventListener("click", onCancel);
      dlg.removeEventListener("cancel", onCancel);
      if (dlg.open) dlg.close();
      resolve(result);
    };
    const onOk = () => finish(true);
    const onCancel = (ev) => { if (ev) ev.preventDefault(); finish(false); };
    ok.addEventListener("click", onOk);
    cancel.addEventListener("click", onCancel);
    dlg.addEventListener("cancel", onCancel);   // Esc
    dlg.showModal();
    ok.focus();
  });
}

// ------------------------------------------------------------------ API

class AuthError extends Error {}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  if (res.status === 401 && state.token) {
    logout("Oturum süresi doldu, tekrar giriş yapın.");
    throw new AuthError("unauthorized");
  }
  let data = null;
  try { data = await res.json(); } catch (_) { /* boş gövde */ }
  if (!res.ok) {
    const detail = data && data.detail;
    const msg = Array.isArray(detail)
      ? detail.map((d) => d.msg).join("; ")
      : (detail || ("HTTP " + res.status));
    throw new Error(msg);
  }
  return data;
}

// ------------------------------------------------------------------ Auth

function loadSession() {
  try {
    state.token = sessionStorage.getItem(TOKEN_KEY);
    state.username = sessionStorage.getItem(USER_KEY);
  } catch (_) { /* depolama yoksa yalnızca bellek */ }
}

function saveSession(token, username) {
  state.token = token;
  state.username = username;
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
    sessionStorage.setItem(USER_KEY, username);
  } catch (_) { /* yoksay */ }
}

function logout(message) {
  state.token = null;
  state.username = null;
  try {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
  } catch (_) { /* yoksay */ }
  stopLive();
  showAuth(message);
}

function setAuthMode(register) {
  state.registerMode = register;
  $("auth-title").textContent = register ? "Kayıt ol" : "Giriş";
  $("auth-submit").textContent = register ? "Kayıt ol" : "Giriş yap";
  $("auth-toggle").textContent = register
    ? "Zaten hesabın var mı? Giriş yap"
    : "Hesabın yok mu? Kayıt ol";
  $("auth-password").autocomplete = register ? "new-password" : "current-password";
  $("auth-password").minLength = register ? 10 : 1;
}

function showAuthError(msg) {
  const e = $("auth-error");
  e.textContent = msg || "";
  e.hidden = !msg;
}

function showAuth(message) {
  $("app-view").hidden = true;
  $("user-box").hidden = true;
  $("auth-view").hidden = false;
  $("live-status").textContent = "";
  showAuthError(message);
}

async function onAuthSubmit(ev) {
  ev.preventDefault();
  const username = $("auth-username").value.trim();
  const password = $("auth-password").value;
  showAuthError("");
  try {
    if (state.registerMode) {
      await api("/api/auth/register", { method: "POST", body: { username, password } });
    }
    const data = await api("/api/auth/login", { method: "POST", body: { username, password } });
    $("auth-password").value = "";
    saveSession(data.access_token, data.username);
    setAuthMode(false);
    showApp();
  } catch (e) {
    showAuthError(e.message);
  }
}

// ------------------------------------------------------------------ Health

async function refreshHealth() {
  const statusEl = $("status");
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    const s = data.scanner || {};
    let text = `scanner: ${s.status} · backend: ${s.backend ?? "-"}`;
    if (s.last_bss_count !== null && s.last_bss_count !== undefined) {
      text += ` · son tarama: ${s.last_bss_count} BSS (${fmtTime(s.last_scan_at)})`;
    }
    if (s.error) text += ` · hata: ${s.error}`;
    statusEl.textContent = text;
    statusEl.className = "status " + (s.status === "ok" ? "ok" : "err");
  } catch (e) {
    statusEl.textContent = "API'ye ulaşılamıyor";
    statusEl.className = "status err";
  }
}

// ------------------------------------------------------------------ Alarmlar

function severityClass(sev) {
  return "sev-" + String(sev || "").toLowerCase();
}

const STATUS_LABEL = { open: "açık", acked: "onaylandı", false_positive: "yanlış alarm" };

const ACTION_DONE = {
  "ack": "Alarm onaylandı",
  "false-positive": "Yanlış alarm olarak işaretlendi",
  "trust-bssid": "BSSID güvenilir olarak eklendi",
  "trust-oui": "Üretici (OUI) profile eklendi",
};

// Tek sebebi bilinmeyen üretici olan alarm: güvenlik türü ve LAA uyumlu →
// profil güven anında bu üreticiyi görmemiş olabilir (README §3.1).
function onlyUnknownOui(reasons) {
  return (reasons || []).length > 0 && reasons.every((r) => r.startsWith("unknown_oui"));
}

async function alertAction(id, action) {
  try {
    await api(`/api/alerts/${id}/${action}`, { method: "POST" });
    toast({ kind: "ok", title: ACTION_DONE[action] || "Tamam" });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "İşlem başarısız", body: e.message });
  }
  refreshAll();
}

async function refreshAlerts() {
  const container = $("alerts");
  const history = $("alert-history").checked;
  const data = await api("/api/alerts?status=" + (history ? "all" : "open"));
  clear(container);
  const alerts = data.alerts || [];
  const openCount = alerts.filter((a) => a.status === "open").length;
  $("alert-count").textContent = history
    ? `(${alerts.length} kayıt, ${openCount} açık)`
    : `(${openCount} açık)`;

  if (alerts.length === 0) {
    container.appendChild(el("p", history ? "Alarm geçmişi boş." : "Açık alarm yok.", "muted"));
    return;
  }

  for (const a of alerts) {
    const card = el("div", null, "alert-card " + severityClass(a.severity));
    if (a.status !== "open") card.classList.add("closed");

    const head = el("div", null, "alert-head");
    head.appendChild(tag(a.severity, severityClass(a.severity)));
    head.appendChild(el("strong", displaySsid(a.ssid)));
    head.appendChild(el("code", a.bssid));
    head.appendChild(tag(STATUS_LABEL[a.status] || a.status, "status-tag"));
    card.appendChild(head);

    const ul = el("ul", null, "reasons");
    for (const r of a.reasons || []) ul.appendChild(el("li", r));
    card.appendChild(ul);

    card.appendChild(el("p",
      `İlk görülme: ${fmtTime(a.first_seen_at)} · alarm: ${fmtTime(a.alerted_at)} · son görülme: ${fmtTime(a.last_seen)}`,
      "muted small"));

    if (a.status === "open") {
      const actions = el("div", null, "row");
      actions.appendChild(button("Onayla (ack)", "", () => alertAction(a.id, "ack")));
      actions.appendChild(button("Yanlış alarm", "", () => alertAction(a.id, "false-positive")));
      actions.appendChild(button("BSSID'ye güven", "warn", async () => {
        const ok = await confirmDialog({
          title: "BSSID'ye güvenilsin mi?",
          message: `${a.bssid} adresi "${displaySsid(a.ssid)}" ağı için güvenilir olarak eklenecek ve bu alarm yanlış alarm sayılacak.`,
          okLabel: "Güven",
          danger: true,
        });
        if (ok) alertAction(a.id, "trust-bssid");
      }));
      if (onlyUnknownOui(a.reasons)) {
        const oui = a.bssid.split(":").slice(0, 3).join(":");
        actions.appendChild(button("Üreticiye güven", "warn", async () => {
          const ok = await confirmDialog({
            title: "Üreticiye güvenilsin mi?",
            message: `${oui} üreticisi "${displaySsid(a.ssid)}" profiline eklenecek. Bu üreticiden aynı güvenlik türüyle yayın yapan AP'ler artık alarm üretmez; yalnızca bu sebeple açık olan benzer alarmlar da kapanır.`,
            okLabel: "Güven",
            danger: true,
          });
          if (ok) alertAction(a.id, "trust-oui");
        }));
      }
      card.appendChild(actions);
    }
    container.appendChild(card);
  }
}

// ------------------------------------------------------------------ Şüpheli ağlar (README §3.4)

async function dismissWarning(id) {
  try {
    await api(`/api/warnings/${id}/dismiss`, { method: "POST" });
    toast({ kind: "ok", title: "Uyarı kapatıldı" });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "İşlem başarısız", body: e.message });
  }
  refreshAll();
}

async function refreshWarnings() {
  const container = $("warnings");
  const history = $("alert-history").checked;
  const data = await api("/api/warnings?status=" + (history ? "all" : "open"));
  clear(container);
  const list = data.warnings || [];
  const openCount = list.filter((w) => w.status === "open").length;
  $("warning-count").textContent = `(${openCount} açık)`;
  if (list.length === 0) {
    container.appendChild(el("p", "Şüpheli ağ yok.", "muted"));
    return;
  }
  for (const w of list) {
    const card = el("div", null, "alert-card sev-warn");
    if (w.status !== "open") card.classList.add("closed");
    const head = el("div", null, "alert-head");
    head.appendChild(tag("ŞÜPHELİ", "sev-warn"));
    head.appendChild(el("strong", displaySsid(w.ssid)));
    if (w.status !== "open") head.appendChild(tag("kapatıldı", "status-tag"));
    card.appendChild(head);

    const ul = el("ul", null, "reasons");
    for (const r of w.reasons || []) ul.appendChild(el("li", r));
    card.appendChild(ul);

    const dl = el("dl", null, "profile");
    for (const [sec, bssids] of Object.entries(w.details || {})) {
      kv(dl, sec, `${bssids.length} BSSID: ${bssids.join(", ")}`);
    }
    card.appendChild(dl);
    card.appendChild(el("p",
      `İlk görülme: ${fmtTime(w.first_seen_at)} · uyarı: ${fmtTime(w.alerted_at)} · son görülme: ${fmtTime(w.last_seen)}`,
      "muted small"));
    if (w.status === "open") {
      const actions = el("div", null, "row");
      actions.appendChild(button("Kapat", "", () => dismissWarning(w.id)));
      card.appendChild(actions);
    }
    container.appendChild(card);
  }
}

function notifyWarning(w) {
  toast({
    kind: "sev-warn",
    title: "Şüpheli ağ",
    body: `${displaySsid(w.ssid)} · ${(w.reasons || [])[0] || ""}`,
    sticky: true,
    actionLabel: "Uyarıya git",
    onAction: () => $("warnings").scrollIntoView({ behavior: "smooth", block: "start" }),
  });
}

function notifyAlert(alert) {
  toast({
    kind: severityClass(alert.severity),
    title: alert.reopened
      ? `${alert.severity} — alarm yeniden açıldı`
      : `${alert.severity} — olası Evil Twin`,
    body: `${displaySsid(alert.ssid)} · ${alert.bssid}`,
    sticky: true,
    actionLabel: "Alarma git",
    onAction: () => $("alerts").scrollIntoView({ behavior: "smooth", block: "start" }),
  });
}

// ------------------------------------------------------------------ Trusted ağlar

async function trustSsid(ssid) {
  try {
    await api("/api/trusted", { method: "POST", body: { ssid } });
    toast({ kind: "ok", title: "Güvenilen ağ eklendi", body: displaySsid(ssid) });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Güvenilir yapılamadı", body: e.message });
  }
  refreshAll();
}

async function deleteTrusted(t) {
  const ok = await confirmDialog({
    title: "Güvenilen ağ kaldırılsın mı?",
    message: `"${displaySsid(t.ssid)}" güvenilir listeden çıkarılacak. Bu ağa ait bilinen BSSID'ler ve alarm geçmişi de silinir.`,
    okLabel: "Kaldır",
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/trusted/${t.id}`, { method: "DELETE" });
    toast({ kind: "ok", title: "Güvenilen ağ kaldırıldı", body: displaySsid(t.ssid) });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Silinemedi", body: e.message });
  }
  refreshAll();
}

async function revokeBssid(t, bssid) {
  const ok = await confirmDialog({
    title: "Güven geri alınsın mı?",
    message: `${bssid} bilinen BSSID listesinden çıkarılacak ve bunun için MEDIUM seviyede bir alarm açılacak.`,
    okLabel: "Geri al",
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/trusted/${t.id}/bssids/${encodeURIComponent(bssid)}`, { method: "DELETE" });
    toast({ kind: "ok", title: "Güven geri alındı", body: bssid });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Geri alınamadı", body: e.message });
  }
  refreshAll();
}

function kv(dl, key, value) {
  dl.appendChild(el("dt", key));
  dl.appendChild(el("dd", value));
}

async function refreshTrusted() {
  const container = $("trusted");
  const data = await api("/api/trusted");
  clear(container);
  const list = data.trusted || [];
  if (list.length === 0) {
    container.appendChild(el("p",
      "Henüz güvenilen ağ yok. Aşağıdaki listeden bir SSID'nin yanındaki “Güven” butonunu kullanın.",
      "muted"));
    return;
  }

  for (const t of list) {
    const box = el("div", null, "trusted-card");
    const head = el("div", null, "section-head");
    head.appendChild(el("h3", displaySsid(t.ssid)));
    head.appendChild(button("Kaldır", "danger small", () => deleteTrusted(t)));
    box.appendChild(head);

    const dl = el("dl", null, "profile");
    kv(dl, "OUI", t.ouis.join(", ") || "-");
    kv(dl, "Güvenlik", t.security_types.join(", ") || "-");
    kv(dl, "Sibling SSID", t.sibling_ssids.map(displaySsid).join(", ") || "-");
    kv(dl, "LAA izinli", t.allow_laa ? "evet" : "hayır");
    kv(dl, "Band", t.bands.map((b) => b + " GHz").join(", ") || "-");
    box.appendChild(dl);

    const details = el("details");
    details.open = state.openDetails.has(t.id);
    details.addEventListener("toggle", () => {
      if (details.open) state.openDetails.add(t.id);
      else state.openDetails.delete(t.id);
    });
    const learned = t.known_bssids.filter((k) => k.source === "auto_learned").length;
    details.appendChild(el("summary",
      `${t.known_bssids.length} bilinen BSSID (${learned} auto_learned)` +
      (t.pending_bssids.length ? ` · ${t.pending_bssids.length} beklemede` : "")));
    const table = el("table");
    const hr = el("tr");
    ["BSSID", "Kaynak", "İlk", "Son", ""].forEach((h) => hr.appendChild(el("th", h)));
    table.appendChild(hr);
    for (const k of t.known_bssids) {
      const row = el("tr");
      row.appendChild(el("td", k.bssid));
      const src = el("td");
      src.appendChild(tag(k.source, "src-" + k.source));
      row.appendChild(src);
      row.appendChild(el("td", fmtTime(k.first_seen)));
      row.appendChild(el("td", fmtTime(k.last_seen)));
      const act = el("td");
      act.appendChild(button("Geri al", "small", () => revokeBssid(t, k.bssid)));
      row.appendChild(act);
      table.appendChild(row);
    }
    details.appendChild(table);
    box.appendChild(details);
    container.appendChild(box);
  }
}

// ------------------------------------------------------------------ Aktif ağlar

function statusCell(st) {
  const td = el("td");
  if (!st) return td;
  if (st.state === "known") td.appendChild(tag(st.source, "src-" + st.source));
  else if (st.state === "pending") td.appendChild(tag(`beklemede ${st.consecutive_seen}`, "pending"));
  else if (st.state === "alert") {
    td.appendChild(tag(st.severity, severityClass(st.severity)));
    if (st.alert_status !== "open") td.appendChild(tag(STATUS_LABEL[st.alert_status] || "", "status-tag"));
  } else if (st.state === "new") td.appendChild(tag("yeni", "pending"));
  return td;
}

async function refreshNetworks() {
  const container = $("networks");
  const data = await api("/api/networks");
  $("scan-info").textContent = data.scan_id ? `(scan #${data.scan_id})` : "";
  clear(container);

  const filter = $("net-filter").value.trim().toLowerCase();
  const nets = (data.networks || [])
    .filter((n) => !filter || displaySsid(n.ssid).toLowerCase().includes(filter))
    // Güvenilen ağlar en üstte
    .sort((a, b) => (b.trusted_id !== null) - (a.trusted_id !== null));

  if (nets.length === 0) {
    container.appendChild(el("p", "Henüz ağ yok.", "muted"));
    return;
  }

  for (const net of nets) {
    const group = el("div", null, "ssid-group" + (net.trusted_id !== null ? " trusted" : "") +
                                  (net.warning_id ? " suspect" : ""));
    const head = el("div", null, "section-head");
    const title = el("h3", displaySsid(net.ssid));
    if (net.ssid === "") title.classList.add("hidden-ssid");
    head.appendChild(title);
    if (net.warning_id) head.appendChild(tag("şüpheli", "sev-warn"));
    if (net.trusted_id !== null) {
      head.appendChild(tag("güvenilen", "trusted-tag"));
    } else if (net.ssid !== "") {
      head.appendChild(button("Güven", "small primary", async () => {
        const ok = await confirmDialog({
          title: "Güvenilen ağ olarak eklensin mi?",
          message: `"${displaySsid(net.ssid)}" için son taramada görünen BSSID'lerden profil çıkarılacak (OUI, güvenlik türü, LAA).`,
          okLabel: "Güven",
        });
        if (ok) trustSsid(net.ssid);
      }));
    }
    group.appendChild(head);

    const table = el("table");
    const hr = el("tr");
    const cols = ["BSSID", "RSSI", "Kanal", "Band", "Güvenlik", "PMF", "LAA"];
    if (net.trusted_id !== null) cols.push("Durum");
    cols.forEach((h) => hr.appendChild(el("th", h)));
    table.appendChild(hr);

    for (const b of net.bssids) {
      const row = el("tr", null, b.stale ? "stale" : "");
      if (b.stale) row.title = "Son taramada görünmedi — son görülme: " + fmtTime(b.last_seen);
      const bssidCell = el("td", b.bssid);
      if (b.stale) bssidCell.appendChild(el("span", " (son taramada yok)", "muted small"));
      row.appendChild(bssidCell);
      row.appendChild(el("td", b.rssi + " dBm"));
      row.appendChild(el("td", String(b.channel)));
      row.appendChild(el("td", b.band + " GHz"));
      row.appendChild(el("td", b.security_type));
      row.appendChild(el("td", b.pmf ?? "-"));
      row.appendChild(el("td", b.is_laa ? "✓" : ""));
      if (net.trusted_id !== null) row.appendChild(statusCell(b.status));
      table.appendChild(row);
    }
    group.appendChild(table);
    container.appendChild(group);
  }
}

// ------------------------------------------------------------------ Survey (README §6)

const PMF_LABEL = {
  required: "zorunlu (required)", capable: "destekli (capable)", none: "yok", unknown: "bilinmiyor",
};
const bandLabel = (k) => (k === "unknown" ? "bilinmiyor" : k + " GHz");

function pct(r) {
  return r === null || r === undefined ? "-" : "%" + (r * 100).toFixed(1);
}

// Yatay bar chart: tek seri, sabit kategori sırası; değer + pay her satırda yazılı
// (renk tek başına bilgi taşımaz). Genişlik CSSOM ile verilir — CSP'ye takılmaz.
function renderBars(container, items, unit, labelFn) {
  clear(container);
  const total = items.reduce((s, i) => s + i.count, 0);
  const max = Math.max(1, ...items.map((i) => i.count));
  for (const it of items) {
    const label = labelFn ? labelFn(it.key) : it.key;
    const share = total ? it.count / total : 0;
    const row = el("div", null, "bar-row" + (it.count === 0 ? " zero" : ""));
    row.title = `${label}: ${it.count} ${unit} (${pct(share)})`;
    row.appendChild(el("span", label, "bar-label"));
    const track = el("div", null, "bar-track");
    const fill = el("div", null, "bar-fill");
    fill.style.width = (it.count / max) * 100 + "%";
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("span", total ? `${it.count} · ${pct(share)}` : "0", "bar-value"));
    container.appendChild(row);
  }
}

function stat(container, value, label) {
  const box = el("div", null, "stat");
  box.appendChild(el("span", String(value), "value"));
  box.appendChild(el("span", label, "label"));
  container.appendChild(box);
}

function renderSurvey() {
  const d = state.surveyData;
  if (!d) return;
  const bySsid = $("survey-unit").value === "ssid";

  const summary = $("survey-summary");
  clear(summary);
  stat(summary, d.unique_bssids, "unique BSSID");
  stat(summary, d.unique_ssids, "unique SSID");
  stat(summary, pct(bySsid ? d.open_ssid_ratio : d.open_bssid_ratio),
       "Open oranı (" + (bySsid ? "SSID" : "BSSID") + ")");
  stat(summary, pct(d.wpa3_bssid_ratio), "WPA3 kullanan BSSID");
  stat(summary, pct(d.pmf_required_ratio), "PMF zorunlu BSSID");
  stat(summary, d.scan_count, "tarama");

  $("survey-sec-title").textContent = "Güvenlik türü (" + (bySsid ? "SSID" : "BSSID") + ")";
  renderBars($("survey-security"), bySsid ? d.security_by_ssid : d.security_by_bssid,
             bySsid ? "SSID" : "BSSID");
  renderBars($("survey-bands"), d.bands, "BSSID", bandLabel);
  renderBars($("survey-pmf"), d.pmf, "BSSID", (k) => PMF_LABEL[k] || k);

  $("survey-note").textContent = d.unique_bssids === 0
    ? "Bu kapsamda henüz gözlem yok. Bir konumda oturum başlatıp birkaç dakika tarama yapın."
    : `Gizli SSID'li ${d.hidden_bssids} BSSID SSID sayımına katılmaz. ` +
      "Open bir ağın taklidini güvenlik türü kontrolü yakalayamaz; tespit yalnızca OUI/LAA " +
      "farkına kalır. OWE şifreli ama kimlik doğrulamasızdır, taklide yine açıktır.";
}

function renderSurveyControls(sess) {
  // Kapsam seçici — seçenekler değişmediyse dokunma (açık dropdown kapanmasın).
  const opts = [["all", "Tüm oturumlar"], ["live", "Anlık (son taramalar)"]].concat(
    sess.sessions.map((s) => [String(s.id), `#${s.id} ${s.name}` + (s.active ? " (aktif)" : "")])
  );
  if (!opts.some((o) => o[0] === state.surveySel)) state.surveySel = "all";
  const key = JSON.stringify(opts);
  const sel = $("survey-select");
  if (key !== state.surveyOptsKey) {
    state.surveyOptsKey = key;
    clear(sel);
    for (const [value, label] of opts) {
      const opt = el("option", label);
      opt.value = value;
      sel.appendChild(opt);
    }
  }
  sel.value = state.surveySel;

  // Aktif oturum kutusu / başlatma formu
  const active = sess.sessions.find((s) => s.id === sess.active_id);
  const form = $("survey-start-form");
  const box = $("survey-active");
  form.hidden = !!active;
  box.hidden = !active && !sess.busy;
  clear(box);
  if (active) {
    box.appendChild(el("span", null, "dot"));
    box.appendChild(el("strong", "Kayıt sürüyor: " + active.name));
    box.appendChild(el("span",
      `başlangıç ${fmtTime(active.started_at)} · ${active.scan_count} tarama · ${active.bssid_count} BSSID`,
      "muted"));
    box.appendChild(button("Oturumu bitir", "small warn", () => stopSurvey(active)));
  } else if (sess.busy) {
    form.hidden = true;
    box.appendChild(el("span", "Başka bir kullanıcının aktif survey oturumu var.", "muted"));
  }

  // Oturum listesi
  $("survey-sessions-summary").textContent = `Oturumlar (${sess.sessions.length})`;
  const list = $("survey-sessions");
  clear(list);
  if (sess.sessions.length === 0) {
    list.appendChild(el("p", "Henüz oturum yok.", "muted small"));
    return;
  }
  const table = el("table");
  const hr = el("tr");
  ["#", "Konum", "Başlangıç", "Bitiş", "Tarama", "BSSID", ""].forEach((h) => hr.appendChild(el("th", h)));
  table.appendChild(hr);
  for (const s of sess.sessions) {
    const row = el("tr");
    row.appendChild(el("td", String(s.id)));
    row.appendChild(el("td", s.name));
    row.appendChild(el("td", fmtTime(s.started_at)));
    row.appendChild(el("td", s.active ? "devam ediyor" : fmtTime(s.ended_at)));
    row.appendChild(el("td", String(s.scan_count)));
    row.appendChild(el("td", String(s.bssid_count)));
    const act = el("td");
    act.appendChild(button("Göster", "small", () => selectSurvey(String(s.id))));
    act.appendChild(button("Sil", "small danger", () => deleteSurvey(s)));
    row.appendChild(act);
    table.appendChild(row);
  }
  list.appendChild(table);
}

async function refreshSurvey() {
  const sess = await api("/api/survey/sessions");
  renderSurveyControls(sess);
  state.surveyData = await api("/api/survey?session=" + encodeURIComponent(state.surveySel));
  renderSurvey();
}

function selectSurvey(value) {
  state.surveySel = value;
  $("survey-select").value = value;
  refreshSurvey().catch(() => {});
}

async function startSurvey(ev) {
  ev.preventDefault();
  const name = $("survey-name").value.trim();
  if (!name) return;
  try {
    const s = await api("/api/survey/sessions", { method: "POST", body: { name } });
    $("survey-name").value = "";
    state.surveySel = String(s.id);
    toast({ kind: "ok", title: "Survey oturumu başladı", body: s.name });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Oturum başlatılamadı", body: e.message });
  }
  refreshSurvey().catch(() => {});
}

async function stopSurvey(s) {
  try {
    await api(`/api/survey/sessions/${s.id}/stop`, { method: "POST" });
    toast({ kind: "ok", title: "Survey oturumu bitti", body: s.name });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Oturum bitirilemedi", body: e.message });
  }
  refreshSurvey().catch(() => {});
}

async function deleteSurvey(s) {
  const ok = await confirmDialog({
    title: "Survey oturumu silinsin mi?",
    message: `"${s.name}" oturumu silinecek. Gözlemleri artık survey'e sayılmaz ve 24 saat içinde temizlenir.`,
    okLabel: "Sil",
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`/api/survey/sessions/${s.id}`, { method: "DELETE" });
    toast({ kind: "ok", title: "Oturum silindi", body: s.name });
  } catch (e) {
    if (!(e instanceof AuthError)) toast({ kind: "err", title: "Silinemedi", body: e.message });
  }
  refreshSurvey().catch(() => {});
}

async function downloadSurveyCsv() {
  try {
    const res = await fetch("/api/survey?format=csv&session=" + encodeURIComponent(state.surveySel), {
      headers: { Authorization: "Bearer " + state.token },
    });
    if (res.status === 401) { logout("Oturum süresi doldu, tekrar giriş yapın."); return; }
    if (!res.ok) throw new Error("HTTP " + res.status);
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `survey-${state.surveySel}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) {
    toast({ kind: "err", title: "CSV indirilemedi", body: e.message });
  }
}

// ------------------------------------------------------------------ Yenileme + WebSocket

let refreshing = false;
async function refreshAll() {
  if (!state.token || refreshing) return;
  refreshing = true;
  try {
    await Promise.all([refreshHealth(), refreshAlerts(), refreshWarnings(), refreshTrusted(),
                       refreshNetworks(), refreshSurvey()]);
  } catch (e) {
    if (!(e instanceof AuthError)) console.warn("yenileme hatası", e);
  } finally {
    refreshing = false;
  }
}

function setLive(text, ok) {
  const s = $("live-status");
  s.textContent = text;
  s.className = "status " + (ok ? "ok" : "err");
}

function connectWs() {
  if (!state.token) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws`);
  state.ws = ws;

  ws.addEventListener("open", () => {
    // Token URL'de değil, ilk mesajda gönderilir (log'lara sızmasın).
    ws.send(JSON.stringify({ type: "auth", token: state.token }));
  });

  ws.addEventListener("message", (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch (_) { return; }
    if (msg.type === "hello") {
      state.wsRetry = 0;
      setLive("canlı bağlantı: açık", true);
    } else if (msg.type === "scan_update") {
      refreshAll();
    } else if (msg.type === "alert") {
      notifyAlert(msg.alert);
      refreshAll();
    } else if (msg.type === "warning") {
      notifyWarning(msg.warning);
      refreshAll();
    } else if (msg.type === "scanner_error") {
      refreshHealth();
    }
  });

  ws.addEventListener("close", (ev) => {
    if (state.ws !== ws) return;          // bilinçli kapatıldı
    state.ws = null;
    if (!state.token) return;
    if (ev.code === 1008) {
      // Token geçersiz / süresi doldu — bir API çağrısı 401 alıp çıkışa yönlendirir.
      refreshAll();
      return;
    }
    setLive("canlı bağlantı koptu — yeniden bağlanıyor…", false);
    const delay = Math.min(30000, 1000 * 2 ** state.wsRetry++);
    setTimeout(connectWs, delay);
  });
}

function stopLive() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = null;
  const ws = state.ws;
  state.ws = null;
  if (ws) ws.close();
}

function showApp() {
  $("auth-view").hidden = true;
  $("app-view").hidden = false;
  $("user-box").hidden = false;
  $("user-name").textContent = state.username || "";
  refreshAll();
  connectWs();
  state.pollTimer = setInterval(refreshAll, POLL_MS);
}

// ------------------------------------------------------------------ Başlangıç

function init() {
  $("auth-form").addEventListener("submit", onAuthSubmit);
  $("auth-toggle").addEventListener("click", () => setAuthMode(!state.registerMode));
  $("logout-btn").addEventListener("click", () => logout());
  $("alert-history").addEventListener("change", () => {
    refreshAlerts().catch(() => {});
    refreshWarnings().catch(() => {});
  });
  $("net-filter").addEventListener("input", () => refreshNetworks().catch(() => {}));
  $("survey-start-form").addEventListener("submit", startSurvey);
  $("survey-select").addEventListener("change", (ev) => selectSurvey(ev.target.value));
  $("survey-unit").addEventListener("change", renderSurvey);
  $("survey-csv").addEventListener("click", downloadSurveyCsv);
  setAuthMode(false);
  refreshHealth();
  setInterval(refreshHealth, POLL_MS);

  loadSession();
  if (state.token) showApp();
  else showAuth();
}

init();
