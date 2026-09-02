// PenToolkit - logica do front-end

// ---- Navegacao entre views ----
document.querySelectorAll(".nav-item").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("view-" + btn.dataset.view).classList.add("active");
  });
});

// ---- Helpers ----
async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return res.json();
}

function loading(el) { el.innerHTML = '<div class="msg info"><span class="spinner"></span>Executando...</div>'; }
function error(el, msg) { el.innerHTML = `<div class="msg error">&#10007; ${escapeHtml(msg)}</div>`; }
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function copy(text) {
  navigator.clipboard.writeText(text).then(() => toast("Copiado!"));
}
function toast(msg) {
  const t = document.createElement("div");
  t.textContent = msg;
  t.style.cssText = "position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#238636;color:#fff;padding:10px 20px;border-radius:8px;font-size:13px;z-index:99;box-shadow:0 4px 12px rgba(0,0,0,.4)";
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 1400);
}
async function withBtn(btn, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  try { await fn(); } finally { btn.disabled = false; btn.textContent = old; }
}

// ---- Google Dorks ----
async function runDorks() {
  const out = document.getElementById("dork-out");
  const domain = document.getElementById("dork-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  const cats = [...document.querySelectorAll("#dork-cats input:checked")].map(c => c.value);
  const engine = document.getElementById("dork-engine").value;
  loading(out);
  const r = await api("/api/dorks", { domain, categories: cats, engine });
  if (!r.ok) return error(out, r.error);
  let html = "";
  for (const [cat, items] of Object.entries(r.data)) {
    html += `<div class="dork-cat"><h4>${escapeHtml(cat)}</h4>`;
    for (const it of items) {
      html += `<div class="dork-item">
        <code>${escapeHtml(it.query)}</code>
        <div class="actions">
          <span class="mini" onclick='copy(${JSON.stringify(it.query)})'>Copiar</span>
          <a class="mini" href="${it.url}" target="_blank" rel="noopener">Abrir &#8599;</a>
        </div></div>`;
    }
    html += "</div>";
  }
  out.innerHTML = html || '<div class="msg info">Nenhuma categoria selecionada.</div>';
}

// ---- Port Scanner ----
async function runPortscan() {
  const out = document.getElementById("ps-out");
  const host = document.getElementById("ps-host").value.trim();
  const ports = document.getElementById("ps-ports").value.trim();
  if (!host) return error(out, "Informe um host.");
  loading(out);
  const r = await api("/api/portscan", { host, ports });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  if (!d.open_ports.length) {
    out.innerHTML = `<div class="msg info">${escapeHtml(d.host)} (${d.ip}) — nenhuma porta aberta encontrada.</div>`;
    return;
  }
  let html = `<div class="card"><div class="kv"><b>Host:</b> ${escapeHtml(d.host)} &nbsp; <b>IP:</b> ${d.ip} &nbsp; <b>Abertas:</b> ${d.open_ports.length}</div></div>`;
  html += "<table><thead><tr><th>Porta</th><th>Serviço</th><th>Banner</th></tr></thead><tbody>";
  for (const p of d.open_ports) {
    html += `<tr><td><span class="badge ok">${p.port}</span></td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(p.banner || "-")}</td></tr>`;
  }
  html += "</tbody></table>";
  out.innerHTML = html;
}

// ---- DNS ----
async function runDns() {
  const out = document.getElementById("dns-out");
  const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await api("/api/dns", { domain });
  if (!r.ok) return error(out, r.error);
  let html = "";
  for (const [type, vals] of Object.entries(r.data)) {
    if (type.startsWith("_")) continue;
    html += `<div class="card"><h4>${type}</h4>`;
    if (vals.length) vals.forEach(v => html += `<div class="kv copyable" onclick='copy(${JSON.stringify(v)})'>${escapeHtml(v)}</div>`);
    else html += `<div class="kv"><span class="badge">vazio</span></div>`;
    html += "</div>";
  }
  if (r.data._warning) html += `<div class="msg info">${escapeHtml(r.data._warning)}</div>`;
  out.innerHTML = html;
}

async function runWhois() {
  const out = document.getElementById("dns-out");
  const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await api("/api/whois", { domain });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<div class="msg info">Servidor: ${escapeHtml(r.data.server)}</div><pre class="raw">${escapeHtml(r.data.raw)}</pre>`;
}

// ---- Headers ----
async function runHeaders() {
  const out = document.getElementById("hd-out");
  const url = document.getElementById("hd-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await api("/api/headers", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  let html = `<div class="card"><div class="kv"><b>URL final:</b> ${escapeHtml(d.final_url)}</div>
    <div class="kv"><b>Status:</b> ${d.status_code}</div></div>`;

  if (Object.keys(d.technologies).length) {
    html += `<div class="card"><h4>Tecnologias detectadas</h4>`;
    for (const [k, v] of Object.entries(d.technologies)) html += `<div class="kv"><b>${escapeHtml(k)}:</b> ${escapeHtml(v)}</div>`;
    html += "</div>";
  }

  html += `<div class="card"><h4>Headers de segurança</h4>`;
  for (const [h, v] of Object.entries(d.security_present)) html += `<div class="kv"><span class="badge ok">presente</span> ${escapeHtml(h)}: ${escapeHtml(v)}</div>`;
  for (const [h, desc] of Object.entries(d.security_missing)) html += `<div class="kv"><span class="badge bad">ausente</span> ${escapeHtml(h)} — <span style="color:var(--muted)">${escapeHtml(desc)}</span></div>`;
  html += "</div>";

  html += `<div class="card"><h4>Todos os headers</h4>`;
  for (const [h, v] of Object.entries(d.headers)) html += `<div class="kv"><b>${escapeHtml(h)}:</b> ${escapeHtml(v)}</div>`;
  html += "</div>";
  out.innerHTML = html;
}

// ---- Subdomain ----
async function runSubdomain() {
  const out = document.getElementById("sub-out");
  const domain = document.getElementById("sub-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await api("/api/subdomain", { domain });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  let html = `<div class="card"><div class="kv"><b>Testados:</b> ${d.tested} &nbsp; <b>Encontrados:</b> ${d.found.length}</div></div>`;
  if (d.found.length) {
    html += "<table><thead><tr><th>Subdomínio</th><th>IP</th></tr></thead><tbody>";
    for (const s of d.found) html += `<tr><td>${escapeHtml(s.subdomain)}</td><td>${s.ip}</td></tr>`;
    html += "</tbody></table>";
  } else html += '<div class="msg info">Nenhum subdomínio resolvido.</div>';
  out.innerHTML = html;
}

// ---- Directory Scan ----
async function runDirscan() {
  const out = document.getElementById("dir-out");
  const url = document.getElementById("dir-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await api("/api/dirscan", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  let html = `<div class="card"><div class="kv"><b>Base:</b> ${escapeHtml(d.base)} &nbsp; <b>Testados:</b> ${d.tested} &nbsp; <b>Achados:</b> ${d.found.length}</div></div>`;
  if (d.found.length) {
    html += "<table><thead><tr><th>Status</th><th>Caminho</th><th>Tamanho</th></tr></thead><tbody>";
    for (const f of d.found) {
      const cls = f.status < 300 ? "ok" : f.status < 400 ? "warn" : "bad";
      html += `<tr><td><span class="badge ${cls}">${f.status}</span></td><td><a class="mini" href="${f.url}" target="_blank" rel="noopener">${escapeHtml(f.path)}</a></td><td>${f.size} B</td></tr>`;
    }
    html += "</tbody></table>";
  } else html += '<div class="msg info">Nenhum caminho interessante encontrado.</div>';
  out.innerHTML = html;
}

// ---- Utils ----
async function runEncode(action) {
  const out = document.getElementById("u-enc-out");
  const text = document.getElementById("u-text").value;
  const method = document.getElementById("u-method").value;
  const r = await api("/api/utils/" + action, { text, method });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<pre class="raw copyable" onclick='copy(${JSON.stringify(r.data.result)})'>${escapeHtml(r.data.result)}</pre>`;
}

async function runHashes() {
  const out = document.getElementById("u-hash-out");
  const text = document.getElementById("u-hash-text").value;
  const r = await api("/api/utils/hashes", { text });
  if (!r.ok) return error(out, r.error);
  let html = "";
  for (const [k, v] of Object.entries(r.data)) html += `<div class="kv copyable" onclick='copy(${JSON.stringify(v)})'><b>${k}:</b> ${v}</div>`;
  out.innerHTML = `<div class="card">${html}</div>`;
}

async function runIdentify() {
  const out = document.getElementById("u-id-out");
  const hash = document.getElementById("u-id-hash").value.trim();
  if (!hash) return error(out, "Informe um hash.");
  const r = await api("/api/utils/identify", { hash });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<div class="card"><div class="kv"><b>Tamanho:</b> ${r.data.length}</div>
    <div class="kv"><b>Candidatos:</b> ${r.data.candidates.map(escapeHtml).join(", ")}</div></div>`;
}

async function runPassword() {
  const out = document.getElementById("u-pw-out");
  const r = await api("/api/utils/password", {
    length: parseInt(document.getElementById("u-pw-len").value) || 16,
    upper: document.getElementById("u-pw-upper").checked,
    digits: document.getElementById("u-pw-digits").checked,
    symbols: document.getElementById("u-pw-symbols").checked,
  });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<pre class="raw copyable" onclick='copy(${JSON.stringify(r.data.password)})'>${escapeHtml(r.data.password)}</pre>`;
}

// Enter dispara a acao principal de cada campo
document.getElementById("dork-domain").addEventListener("keydown", e => e.key === "Enter" && runDorks());
document.getElementById("ps-host").addEventListener("keydown", e => e.key === "Enter" && runPortscan());
document.getElementById("dns-domain").addEventListener("keydown", e => e.key === "Enter" && runDns());
document.getElementById("hd-url").addEventListener("keydown", e => e.key === "Enter" && runHeaders());
document.getElementById("sub-domain").addEventListener("keydown", e => e.key === "Enter" && runSubdomain());
document.getElementById("dir-url").addEventListener("keydown", e => e.key === "Enter" && runDirscan());
