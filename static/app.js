// Dashboard mantığı. GÜVENLİK: SSID'ler saldırgan kontrollü veridir (README §5.3).
// Her zaman textContent ile basılır; asla innerHTML kullanılmaz.

"use strict";

const REFRESH_MS = 5000;

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = text; // XSS-safe
  if (cls) node.className = cls;
  return node;
}

function displaySsid(ssid) {
  // Gizli / boş SSID güvenli gösterim (README §5.3).
  if (ssid === null || ssid === undefined || ssid === "") return "<hidden>";
  return ssid;
}

async function refreshHealth() {
  const statusEl = document.getElementById("status");
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    const s = data.scanner || {};
    let text = `scanner: ${s.status} · backend: ${s.backend ?? "-"}`;
    if (s.last_bss_count !== null && s.last_bss_count !== undefined) {
      text += ` · son tarama: ${s.last_bss_count} BSS`;
    }
    if (s.error) text += ` · hata: ${s.error}`;
    statusEl.textContent = text;
    statusEl.className = "status " + (s.status === "ok" ? "ok" : "err");
  } catch (e) {
    statusEl.textContent = "API'ye ulaşılamıyor";
    statusEl.className = "status err";
  }
}

async function refreshNetworks() {
  const container = document.getElementById("networks");
  const info = document.getElementById("scan-info");
  try {
    const res = await fetch("/api/networks");
    const data = await res.json();
    info.textContent = data.scan_id ? `(scan #${data.scan_id})` : "";
    container.textContent = "";

    if (!data.networks || data.networks.length === 0) {
      container.appendChild(el("p", "Henüz ağ yok.", "muted"));
      return;
    }

    for (const net of data.networks) {
      const group = el("div", null, "ssid-group");
      group.appendChild(el("h3", displaySsid(net.ssid)));

      const table = el("table");
      const head = el("tr");
      ["BSSID", "RSSI", "Kanal", "Band", "Güvenlik", "PMF", "LAA"].forEach((h) =>
        head.appendChild(el("th", h))
      );
      table.appendChild(head);

      for (const b of net.bssids) {
        const row = el("tr");
        row.appendChild(el("td", b.bssid));
        row.appendChild(el("td", b.rssi + " dBm"));
        row.appendChild(el("td", String(b.channel)));
        row.appendChild(el("td", b.band + " GHz"));
        row.appendChild(el("td", b.security_type));
        row.appendChild(el("td", b.pmf ?? "-"));
        row.appendChild(el("td", b.is_laa ? "✓" : ""));
        table.appendChild(row);
      }
      group.appendChild(table);
      container.appendChild(group);
    }
  } catch (e) {
    container.textContent = "";
    container.appendChild(el("p", "Ağ listesi alınamadı.", "muted"));
  }
}

function tick() {
  refreshHealth();
  refreshNetworks();
}

tick();
setInterval(tick, REFRESH_MS);
