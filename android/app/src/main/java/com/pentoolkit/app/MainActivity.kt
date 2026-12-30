package com.pentoolkit.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.WebView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.exifinterface.media.ExifInterface
import android.content.pm.PackageManager
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.MessageDigest

/**
 * Activity unica: hospeda uma WebView que renderiza o dashboard (assets/index.html)
 * e injeta a ponte nativa "PenNative", que executa o trabalho de rede real
 * (sockets, DNS, HTTP, WiFi) fora do alcance do JavaScript do WebView.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var nativeBridge: NativeBridge
    private var exifCallId: String? = null
    private var vpnCallId: String? = null
    private var fileAnalysisCallId: String? = null
    private var fileAnalysisMode: String? = null

    // Seletor de imagem (SAF) para o exiftool-lite. Registrado antes do onResume.
    private val exifPicker =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val cid = exifCallId ?: return@registerForActivityResult
            exifCallId = null
            val json = if (uri == null) "{\"ok\":false,\"error\":\"Seleção cancelada.\"}"
            else readExifJson(uri)
            resolveJs(cid, json)
        }

    // Seletor de QUALQUER arquivo (SAF), usado por strings/binwalk/carving.
    // Le os bytes aqui (I/O rapido) e repassa pra NativeBridge.processPickedFile,
    // que faz a analise pesada fora da UI thread.
    private val filePicker =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val cid = fileAnalysisCallId ?: return@registerForActivityResult
            val mode = fileAnalysisMode ?: "strings"
            fileAnalysisCallId = null
            fileAnalysisMode = null
            if (uri == null) {
                resolveJs(cid, "{\"ok\":false,\"error\":\"Seleção cancelada.\"}")
            } else {
                try {
                    val name = queryDisplayName(uri) ?: "arquivo"
                    val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: throw IllegalStateException("Não foi possível ler o arquivo.")
                    nativeBridge.processPickedFile(cid, mode, bytes, name)
                } catch (e: Exception) {
                    resolveJs(cid, "{\"ok\":false,\"error\":${JSONObject.quote("Falha ao ler arquivo: ${e.message}")}}")
                }
            }
        }

    // Dialogo de consentimento de VPN (obrigatorio pelo Android para o monitor de DNS).
    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val cid = vpnCallId ?: return@registerForActivityResult
            vpnCallId = null
            if (result.resultCode == RESULT_OK) {
                startForegroundService(Intent(this, DnsMonitorVpnService::class.java))
                resolveJs(cid, "{\"ok\":true,\"data\":{\"started\":true}}")
            } else {
                resolveJs(cid, "{\"ok\":false,\"error\":\"Permissão de VPN negada pelo usuário.\"}")
            }
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
        }

        nativeBridge = NativeBridge(webView)
        webView.addJavascriptInterface(nativeBridge, "PenNative")
        webView.loadUrl("file:///android_asset/index.html")

        requestWifiPermissions()
    }

    /** Solicita as permissoes necessarias para o scan de WiFi (localizacao / nearby). */
    fun requestWifiPermissions() {
        val needed = mutableListOf<String>()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.NEARBY_WIFI_DEVICES)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        // Bluetooth Recon (API 31+) e notificacao do monitor de DNS (API 33+).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_SCAN)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.BLUETOOTH_SCAN)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (needed.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, needed.toTypedArray(), REQ_WIFI)
        }
    }

    /** Chamado pela ponte nativa: abre o seletor e guarda o callId da promise. */
    fun pickImageForExif(callId: String) {
        exifCallId = callId
        try {
            exifPicker.launch(arrayOf("image/*"))
        } catch (e: Exception) {
            exifCallId = null
            resolveJs(callId, "{\"ok\":false,\"error\":\"Sem app de arquivos disponível.\"}")
        }
    }

    /** Chamado pela ponte nativa: abre o seletor de qualquer arquivo (strings/binwalk/carve). */
    fun pickFileForAnalysis(callId: String, mode: String) {
        fileAnalysisCallId = callId
        fileAnalysisMode = mode
        try {
            filePicker.launch(arrayOf("*/*"))
        } catch (e: Exception) {
            fileAnalysisCallId = null
            fileAnalysisMode = null
            resolveJs(callId, "{\"ok\":false,\"error\":\"Sem app de arquivos disponível.\"}")
        }
    }

    private fun queryDisplayName(uri: Uri): String? = try {
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) c.getString(idx) else null
        }
    } catch (_: Exception) {
        null
    }

    /** Chamado pela ponte nativa: pede o consentimento de VPN e, se concedido, inicia o monitor de DNS. */
    fun requestVpnPermission(callId: String) {
        val intent = VpnService.prepare(this)
        if (intent == null) {
            // Ja autorizado anteriormente.
            startForegroundService(Intent(this, DnsMonitorVpnService::class.java))
            resolveJs(callId, "{\"ok\":true,\"data\":{\"started\":true}}")
        } else {
            vpnCallId = callId
            try {
                vpnPermission.launch(intent)
            } catch (e: Exception) {
                vpnCallId = null
                resolveJs(callId, "{\"ok\":false,\"error\":\"Não foi possível abrir o diálogo de VPN.\"}")
            }
        }
    }

    private fun resolveJs(callId: String, payload: String) {
        val js = "window.__penResolve(${JSONObject.quote(callId)}, ${JSONObject.quote(payload)});"
        webView.post { webView.evaluateJavascript(js, null) }
    }

    private fun readExifJson(uri: Uri): String {
        return try {
            val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                ?: throw IllegalStateException("Nao foi possivel ler o arquivo.")
            val exif = ExifInterface(ByteArrayInputStream(bytes))
            val meta = JSONObject()
            fun grab(label: String, tag: String) {
                exif.getAttribute(tag)?.let { if (it.isNotBlank()) meta.put(label, it) }
            }
            grab("Fabricante", ExifInterface.TAG_MAKE)
            grab("Modelo", ExifInterface.TAG_MODEL)
            grab("Software", ExifInterface.TAG_SOFTWARE)
            grab("Data/hora", ExifInterface.TAG_DATETIME)
            grab("Data original", ExifInterface.TAG_DATETIME_ORIGINAL)
            grab("Largura", ExifInterface.TAG_IMAGE_WIDTH)
            grab("Altura", ExifInterface.TAG_IMAGE_LENGTH)
            grab("Orientação", ExifInterface.TAG_ORIENTATION)
            grab("ISO", ExifInterface.TAG_PHOTOGRAPHIC_SENSITIVITY)
            grab("Exposição", ExifInterface.TAG_EXPOSURE_TIME)
            grab("Abertura", ExifInterface.TAG_F_NUMBER)
            grab("Foco (mm)", ExifInterface.TAG_FOCAL_LENGTH)
            val data = JSONObject().put("exif", meta)
            val latLong = FloatArray(2)
            if (exif.getLatLong(latLong)) {
                data.put("gps", JSONObject().apply {
                    put("lat", latLong[0].toDouble())
                    put("lon", latLong[1].toDouble())
                    put("maps", "https://maps.google.com/?q=${latLong[0]},${latLong[1]}")
                })
            }
            exif.getAttribute(ExifInterface.TAG_GPS_ALTITUDE)?.let { data.put("altitude", it) }

            // Hashes locais p/ comparar/identificar a imagem depois - nunca saem do
            // aparelho (so usados aqui e, se o usuario quiser, digitados em outro
            // lugar manualmente). sha256 = identidade exata; dHash = perceptual
            // (acha a mesma imagem recomprimida/redimensionada).
            data.put("sha256", MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) })
            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            if (bmp != null) {
                data.put("width", bmp.width)
                data.put("height", bmp.height)
                data.put("dhash", computeDHash(bmp))
                bmp.recycle()
            }
            JSONObject().put("ok", true).put("data", data).toString()
        } catch (e: Exception) {
            "{\"ok\":false,\"error\":${JSONObject.quote("Falha ao ler EXIF: ${e.message}")}}"
        }
    }

    // dHash (difference hash) de 64 bits: reduz p/ 9x8 em escala de cinza e
    // compara pixels adjacentes - imagens visualmente parecidas dao hashes
    // parecidos (poucos bits diferentes), mesmo apos recompressao/resize.
    private fun computeDHash(bmp: android.graphics.Bitmap): String {
        val resized = android.graphics.Bitmap.createScaledBitmap(bmp, 9, 8, true)
        var hash = 0L
        var bit = 0
        for (y in 0 until 8) {
            for (x in 0 until 8) {
                val g1 = grayscale(resized.getPixel(x, y))
                val g2 = grayscale(resized.getPixel(x + 1, y))
                if (g1 < g2) hash = hash or (1L shl bit)
                bit++
            }
        }
        resized.recycle()
        return java.lang.Long.toHexString(hash).padStart(16, '0')
    }

    private fun grayscale(pixel: Int): Int {
        val r = (pixel shr 16) and 0xff
        val g = (pixel shr 8) and 0xff
        val b = pixel and 0xff
        return (r + g + b) / 3
    }

    override fun onDestroy() {
        webView.destroy()
        super.onDestroy()
    }

    companion object {
        const val REQ_WIFI = 1001
    }
}
