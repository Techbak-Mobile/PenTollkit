# PenToolkit — App Android (APK)

Versão Android nativa do PenToolkit: um app de reconhecimento para pentest
com várias ferramentas numa interface única, com destaque para o gerador de
**Google Dorks**.

> ⚠️ **USO AUTORIZADO SOMENTE.** Use apenas contra sistemas que você possui ou
> para os quais tem autorização escrita explícita. Uso indevido pode ser crime
> (Brasil: Lei 12.737/2012 e Lei 14.155/2021).

## APK pronto

O APK debug já compilado está em:

```
android/app/build/outputs/apk/debug/app-debug.apk
```

(uma cópia também está na raiz do projeto como `PenToolkit-debug.apk`).

Instale no celular habilitando "fontes desconhecidas" e abrindo o arquivo,
ou via ADB:

```bash
adb install -r PenToolkit-debug.apk
```

Requer **Android 8.0 (API 26)** ou superior.

## Arquitetura

O app é uma `WebView` que renderiza o dashboard (`assets/index.html` +
`style.css` + `app.js`) mais uma **ponte nativa Kotlin** (`NativeBridge.kt`)
exposta ao JavaScript como `window.PenNative`.

- **Lógica pura** (Google Dorks, encode/decode, identificação de hash, gerador
  de senhas) roda direto no JavaScript da WebView.
- **Trabalho de rede** (port scan, DNS, WHOIS, HTTP headers, subdomínios,
  directory scan, hashes MD5/SHA) roda em Kotlin usando os sockets do Android —
  algo que o JavaScript de uma WebView não consegue fazer.

O JS chama `PenNative.call(action, paramsJson, callId)`; o Kotlin processa numa
thread pool e devolve o resultado via `window.__penResolve(callId, payload)`.

```
android/
├── app/
│   ├── build.gradle.kts
│   └── src/main/
│       ├── AndroidManifest.xml        # permissões INTERNET, cleartext
│       ├── java/com/pentoolkit/app/
│       │   ├── MainActivity.kt        # hospeda a WebView + injeta a ponte
│       │   └── NativeBridge.kt        # toda a lógica de rede nativa
│       ├── assets/                    # dashboard (HTML/CSS/JS)
│       └── res/                       # tema, ícone adaptativo
├── build.gradle.kts
├── settings.gradle.kts
└── gradlew(.bat)
```

## Recompilar

Requer JDK 17+ (o Android Studio traz um em `.../Android Studio/jbr`) e o
Android SDK (platform 34, build-tools 34). Ajuste `local.properties` com o
caminho do seu SDK, então:

```bash
# Windows (PowerShell)
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
cd android
.\gradlew.bat assembleDebug        # APK debug
.\gradlew.bat assembleRelease      # APK release (precisa de keystore para assinar)
```

Ou abra a pasta `android/` no Android Studio e use **Build > Build APK(s)**.

## Ferramentas

| Módulo | O que faz |
|--------|-----------|
| 🔍 Google Dorks | Queries de busca avançada categorizadas + links para Google/Bing/DuckDuckGo. |
| 📡 Port Scanner | Scan TCP connect nas portas comuns ou range custom, com banner grabbing. |
| 🌐 DNS / WHOIS | Registros A/AAAA/MX/NS/TXT/CNAME/SOA (via dnsjava) e WHOIS na porta 43. |
| 📜 HTTP Headers | Headers de resposta, avaliação de headers de segurança, fingerprint. |
| 🌱 Subdomínios | Brute-force DNS de subdomínios comuns. |
| 📁 Directory Scan | Descoberta de diretórios/arquivos comuns via HTTP. |
| 🔧 Utils | Encode/decode (Base64/URL/Hex/HTML), hashes, identificação de hash, senhas. |
