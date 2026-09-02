# Mantem a ponte JavaScript acessivel a WebView em builds release.
-keepclassmembers class com.pentoolkit.app.NativeBridge {
    public *;
}
-keepattributes JavascriptInterface
