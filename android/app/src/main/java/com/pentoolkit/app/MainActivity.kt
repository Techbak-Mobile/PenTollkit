package com.pentoolkit.app

import android.Manifest
import android.annotation.SuppressLint
import android.net.Uri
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

/**
 * Activity unica: hospeda uma WebView que renderiza o dashboard (assets/index.html)
 * e injeta a ponte nativa "PenNative", que executa o trabalho de rede real
 * (sockets, DNS, HTTP, WiFi) fora do alcance do JavaScript do WebView.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private var exifCallId: String? = null

    // Seletor de imagem (SAF) para o exiftool-lite. Registrado antes do onResume.
    private val exifPicker =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val cid = exifCallId ?: return@registerForActivityResult
            exifCallId = null
            val json = if (uri == null) "{\"ok\":false,\"error\":\"Seleção cancelada.\"}"
            else readExifJson(uri)
            resolveJs(cid, json)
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

        webView.addJavascriptInterface(NativeBridge(webView), "PenNative")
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

    private fun resolveJs(callId: String, payload: String) {
        val js = "window.__penResolve(${JSONObject.quote(callId)}, ${JSONObject.quote(payload)});"
        webView.post { webView.evaluateJavascript(js, null) }
    }

    private fun readExifJson(uri: Uri): String {
        return try {
            contentResolver.openInputStream(uri).use { input ->
                val exif = ExifInterface(input!!)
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
                JSONObject().put("ok", true).put("data", data).toString()
            }
        } catch (e: Exception) {
            "{\"ok\":false,\"error\":${JSONObject.quote("Falha ao ler EXIF: ${e.message}")}}"
        }
    }

    override fun onDestroy() {
        webView.destroy()
        super.onDestroy()
    }

    companion object {
        const val REQ_WIFI = 1001
    }
}
