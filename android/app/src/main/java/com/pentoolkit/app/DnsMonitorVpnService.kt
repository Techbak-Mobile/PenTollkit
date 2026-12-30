package com.pentoolkit.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Monitor de tráfego DNS sem root: cria uma VPN local (VpnService) que roteia
 * apenas os servidores DNS configurados no aparelho para o túnel, intercepta
 * as consultas (UDP porta 53), repassa de verdade ao DNS real via socket
 * protegido (protect()) e devolve a resposta ao app original fazendo NAT
 * simples (troca IP/porta e recalcula checksum). O restante do tráfego
 * (não destinado aos IPs de DNS roteados) nunca entra no túnel, então a
 * navegação normal do aparelho não é afetada.
 *
 * USO AUTORIZADO SOMENTE - mostra apenas os dominios consultados pelo
 * proprio aparelho, nao decodifica trafego HTTPS nem de terceiros.
 */
class DnsMonitorVpnService : VpnService() {

    private var tunFd: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val pool = Executors.newCachedThreadPool()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (running.compareAndSet(false, true)) {
            startForegroundNotification()
            try {
                startTunnel()
            } catch (e: Exception) {
                record("erro", e.message ?: "falha ao iniciar", "ERROR", emptyList(), null)
                running.set(false)
                stopSelf()
            }
        }
        return START_STICKY
    }

    private fun startTunnel() {
        val dnsServers = getConfiguredDnsServers()
        val builder = Builder()
            .setSession("PenToolkit DNS Monitor")
            .addAddress("10.231.0.2", 32)
            .setMtu(1500)
        for (dns in dnsServers) {
            try {
                builder.addRoute(dns, 32)
                builder.addDnsServer(dns)
            } catch (_: Exception) {
            }
        }
        val fd = builder.establish() ?: throw IllegalStateException("Nao foi possivel estabelecer a VPN local.")
        tunFd = fd
        isRunning = true
        pool.execute { runLoop(fd) }
    }

    private fun getConfiguredDnsServers(): List<String> {
        val servers = linkedSetOf<String>()
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            val net = cm.activeNetwork
            val props = if (net != null) cm.getLinkProperties(net) else null
            props?.dnsServers?.forEach { servers.add(it.hostAddress ?: return@forEach) }
        } catch (_: Exception) {
        }
        // Fallback: resolvedores publicos conhecidos, para garantir que algo seja monitorado.
        servers.add("8.8.8.8"); servers.add("1.1.1.1"); servers.add("8.8.4.4")
        return servers.filter { it.contains(".") }.take(8) // so IPv4 por simplicidade
    }

    private fun runLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running.get()) {
            try {
                val len = input.read(buffer)
                if (len <= 0) continue
                handlePacket(buffer, len, output)
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    /** Processa um pacote IPv4 vindo do túnel; so trata UDP:53, repassa de verdade e responde via NAT. */
    private fun handlePacket(buf: ByteArray, len: Int, output: FileOutputStream) {
        if (len < 20) return
        val versionIhl = buf[0].toInt() and 0xFF
        if ((versionIhl shr 4) != 4) return // so IPv4
        val ihl = (versionIhl and 0x0F) * 4
        val protocol = buf[9].toInt() and 0xFF
        if (protocol != 17) return // so UDP
        if (len < ihl + 8) return

        val srcIp = buf.copyOfRange(12, 16)
        val dstIp = buf.copyOfRange(16, 20)
        val udpOffset = ihl
        val srcPort = ((buf[udpOffset].toInt() and 0xFF) shl 8) or (buf[udpOffset + 1].toInt() and 0xFF)
        val dstPort = ((buf[udpOffset + 2].toInt() and 0xFF) shl 8) or (buf[udpOffset + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val udpLen = ((buf[udpOffset + 4].toInt() and 0xFF) shl 8) or (buf[udpOffset + 5].toInt() and 0xFF)
        val dataOffset = udpOffset + 8
        val dataLen = (udpLen - 8).coerceAtLeast(0).coerceAtMost(len - dataOffset)
        if (dataLen <= 0) return
        val dnsPayload = buf.copyOfRange(dataOffset, dataOffset + dataLen)

        val qname = parseDnsQuestionName(dnsPayload)
        val qtype = parseDnsQuestionType(dnsPayload)
        val appLabel = resolveOwnerApp(srcIp, srcPort, dstIp, dstPort)

        // Repassa de verdade ao servidor DNS real (o proprio destino do pacote).
        try {
            val dstAddr = InetAddress.getByAddress(dstIp)
            val socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 4000
            socket.send(DatagramPacket(dnsPayload, dnsPayload.size, dstAddr, dstPort))
            val respBuf = ByteArray(4096)
            val respPacket = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPacket)
            socket.close()

            val respPayload = respBuf.copyOf(respPacket.length)
            if (qname.isNotEmpty()) {
                record(qname, qtype, parseDnsRcode(respPayload), parseDnsAnswers(respPayload), appLabel)
            }
            val reply = buildUdpIpv4Reply(
                srcIpOrig = dstIp, dstIpOrig = srcIp,
                srcPortOrig = dstPort, dstPortOrig = srcPort,
                payload = respPayload
            )
            synchronized(output) { output.write(reply) }
        } catch (_: Exception) {
            // Timeout/sem resposta: apenas descarta: o app que fez a consulta vai re-tentar.
            if (qname.isNotEmpty()) record(qname, qtype, "TIMEOUT", emptyList(), appLabel)
        }
    }

    /**
     * Descobre qual app (uid) e dona da consulta, via ConnectivityManager.getConnectionOwnerUid.
     * So funciona a partir do Android 10 (API 29) e so sem permissao especial porque esta VPN
     * e a VPN ativa do dispositivo - nao serve para espiar outras conexoes fora do tunel.
     */
    private fun resolveOwnerApp(srcIp: ByteArray, srcPort: Int, dstIp: ByteArray, dstPort: Int): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
            val local = InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort)
            val uid = cm.getConnectionOwnerUid(17 /* IPPROTO_UDP */, local, remote)
            if (uid <= 0) return null
            val pm = packageManager
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return null
            pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
        } catch (_: Exception) {
            null
        }
    }

    /** Extrai o nome consultado (QNAME) de um payload DNS, sem decodificar o resto do pacote. */
    private fun parseDnsQuestionName(dns: ByteArray): String {
        return try {
            if (dns.size < 13) return ""
            val sb = StringBuilder()
            var i = 12
            while (i < dns.size) {
                val labelLen = dns[i].toInt() and 0xFF
                if (labelLen == 0) break
                i++
                if (i + labelLen > dns.size) break
                sb.append(String(dns, i, labelLen, Charsets.US_ASCII)).append('.')
                i += labelLen
            }
            sb.toString().trimEnd('.')
        } catch (_: Exception) {
            ""
        }
    }

    private fun parseDnsQuestionType(dns: ByteArray): String {
        return try {
            var i = 12
            while (i < dns.size) {
                val labelLen = dns[i].toInt() and 0xFF
                if (labelLen == 0) { i++; break }
                i += labelLen + 1
            }
            if (i + 2 > dns.size) return "?"
            val qtype = ((dns[i].toInt() and 0xFF) shl 8) or (dns[i + 1].toInt() and 0xFF)
            when (qtype) { 1 -> "A"; 28 -> "AAAA"; 5 -> "CNAME"; 15 -> "MX"; 16 -> "TXT"; 2 -> "NS"; else -> "#$qtype" }
        } catch (_: Exception) {
            "?"
        }
    }

    /** Le o codigo de resposta (RCODE) do cabecalho de uma resposta DNS. */
    private fun parseDnsRcode(dns: ByteArray): String {
        if (dns.size < 4) return "?"
        val rcode = (dns[3].toInt() and 0xFF) and 0x0F
        return when (rcode) {
            0 -> "NOERROR"; 1 -> "FORMERR"; 2 -> "SERVFAIL"; 3 -> "NXDOMAIN"
            4 -> "NOTIMP"; 5 -> "REFUSED"; else -> "RCODE_$rcode"
        }
    }

    /** Pula um nome DNS (com suporte a ponteiro de compressao 0xC0) e retorna o offset seguinte. */
    private fun skipDnsName(dns: ByteArray, start: Int): Int {
        var i = start
        while (i < dns.size) {
            val lenByte = dns[i].toInt() and 0xFF
            if (lenByte == 0) { i++; break }
            if ((lenByte and 0xC0) == 0xC0) { i += 2; break } // ponteiro de compressao: termina o nome aqui
            i += 1 + lenByte
        }
        return i
    }

    /** Extrai os enderecos resolvidos (registros A/AAAA) da secao de respostas de um payload DNS. */
    private fun parseDnsAnswers(dns: ByteArray): List<String> {
        val out = mutableListOf<String>()
        try {
            if (dns.size < 12) return out
            val qdcount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
            val ancount = ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF)
            var i = 12
            repeat(qdcount) {
                i = skipDnsName(dns, i) + 4 // qtype(2) + qclass(2)
            }
            repeat(ancount) {
                if (i >= dns.size) return@repeat
                i = skipDnsName(dns, i)
                if (i + 10 > dns.size) return out
                val type = ((dns[i].toInt() and 0xFF) shl 8) or (dns[i + 1].toInt() and 0xFF)
                val rdlen = ((dns[i + 8].toInt() and 0xFF) shl 8) or (dns[i + 9].toInt() and 0xFF)
                val rdataOffset = i + 10
                if (rdataOffset + rdlen > dns.size) return out
                when (type) {
                    1 -> if (rdlen == 4) out.add(
                        dns.copyOfRange(rdataOffset, rdataOffset + 4).joinToString(".") { (it.toInt() and 0xFF).toString() }
                    )
                    28 -> if (rdlen == 16) out.add(
                        InetAddress.getByAddress(dns.copyOfRange(rdataOffset, rdataOffset + 16)).hostAddress ?: ""
                    )
                }
                i = rdataOffset + rdlen
            }
        } catch (_: Exception) {
        }
        return out.filter { it.isNotEmpty() }
    }

    /** Monta um pacote IPv4/UDP completo (com checksum) para devolver a resposta ao app de origem. */
    private fun buildUdpIpv4Reply(
        srcIpOrig: ByteArray, dstIpOrig: ByteArray, srcPortOrig: Int, dstPortOrig: Int, payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val packet = ByteArray(totalLen)

        // Cabecalho IPv4
        packet[0] = 0x45 // versao 4, IHL 5 (20 bytes, sem opcoes)
        packet[1] = 0
        packet[2] = ((totalLen shr 8) and 0xFF).toByte(); packet[3] = (totalLen and 0xFF).toByte()
        packet[4] = 0; packet[5] = 0 // id
        packet[6] = 0x40.toByte(); packet[7] = 0 // flags: don't fragment
        packet[8] = 64 // TTL
        packet[9] = 17 // UDP
        packet[10] = 0; packet[11] = 0 // checksum (calculado abaixo)
        System.arraycopy(srcIpOrig, 0, packet, 12, 4)
        System.arraycopy(dstIpOrig, 0, packet, 16, 4)
        val ipChecksum = checksum16(packet, 0, 20)
        packet[10] = ((ipChecksum shr 8) and 0xFF).toByte(); packet[11] = (ipChecksum and 0xFF).toByte()

        // Cabecalho UDP
        val udpOff = 20
        packet[udpOff] = ((srcPortOrig shr 8) and 0xFF).toByte(); packet[udpOff + 1] = (srcPortOrig and 0xFF).toByte()
        packet[udpOff + 2] = ((dstPortOrig shr 8) and 0xFF).toByte(); packet[udpOff + 3] = (dstPortOrig and 0xFF).toByte()
        packet[udpOff + 4] = ((udpLen shr 8) and 0xFF).toByte(); packet[udpOff + 5] = (udpLen and 0xFF).toByte()
        packet[udpOff + 6] = 0; packet[udpOff + 7] = 0
        System.arraycopy(payload, 0, packet, udpOff + 8, payload.size)

        val udpChecksum = udpChecksum16(srcIpOrig, dstIpOrig, packet, udpOff, udpLen)
        packet[udpOff + 6] = ((udpChecksum shr 8) and 0xFF).toByte(); packet[udpOff + 7] = (udpChecksum and 0xFF).toByte()
        return packet
    }

    private fun checksum16(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (buf[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun udpChecksum16(srcIp: ByteArray, dstIp: ByteArray, packet: ByteArray, udpOffset: Int, udpLen: Int): Int {
        // Pseudo-cabecalho: srcIp(4) + dstIp(4) + zero(1) + protocolo(1) + udpLen(2)
        val pseudo = ByteArray(12 + udpLen + (udpLen % 2))
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0; pseudo[9] = 17
        pseudo[10] = ((udpLen shr 8) and 0xFF).toByte(); pseudo[11] = (udpLen and 0xFF).toByte()
        System.arraycopy(packet, udpOffset, pseudo, 12, udpLen)
        return checksum16(pseudo, 0, pseudo.size)
    }

    private fun startForegroundNotification() {
        val channelId = "pentoolkit_vpn"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            mgr?.createNotificationChannel(
                NotificationChannel(channelId, "Monitor de trafego", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val stopIntent = Intent(this, DnsMonitorVpnService::class.java).setAction(ACTION_STOP)
        val stopPending = PendingIntent.getService(
            this, 0, stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = NotificationCompat.Builder(this, channelId)
            .setContentTitle("PenToolkit: monitor de DNS ativo")
            .setContentText("Observando consultas DNS do aparelho. Toque para parar.")
            .setSmallIcon(android.R.drawable.ic_menu_view)
            .setOngoing(true)
            .setContentIntent(stopPending)
            .build()
        startForeground(NOTIF_ID, notif)
    }

    override fun onDestroy() {
        running.set(false)
        isRunning = false
        try { tunFd?.close() } catch (_: Exception) {
        }
        pool.shutdownNow()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    companion object {
        const val ACTION_STOP = "com.pentoolkit.app.VPN_STOP"
        private const val NOTIF_ID = 42
        private const val MAX_LOG = 300
        private val logDeque = ConcurrentLinkedDeque<JSONObject>()
        private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

        @Volatile
        var isRunning: Boolean = false
            private set

        fun snapshot(): JSONArray {
            val arr = JSONArray()
            logDeque.forEach { arr.put(it) }
            return arr
        }

        private fun record(domain: String, qtype: String, rcode: String, answers: List<String>, app: String?) {
            val entry = JSONObject().apply {
                put("time", timeFmt.format(Date()))
                put("domain", domain)
                put("type", qtype)
                put("rcode", rcode)
                if (answers.isNotEmpty()) put("answers", JSONArray(answers))
                if (app != null) put("app", app)
            }
            logDeque.addFirst(entry)
            while (logDeque.size > MAX_LOG) logDeque.removeLast()
        }
    }
}
