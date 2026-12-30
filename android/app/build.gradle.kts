plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.pentoolkit.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.pentoolkit.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 6
        versionName = "0.6.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    // Resolucao de registros DNS (A/AAAA/MX/NS/TXT/CNAME/SOA).
    implementation("dnsjava:dnsjava:3.5.3")
    // Leitura de metadados EXIF (exiftool-lite): GPS, camera, timestamps.
    implementation("androidx.exifinterface:exifinterface:1.3.7")
    // Cliente SMB puro-Java (SMBmap-lite: enumerar shares e testar acesso). LGPL.
    implementation("eu.agno3.jcifs:jcifs-ng:2.1.10")
    // Cliente SNMP puro-Java (snmpwalk). Apache-2.0.
    implementation("org.snmp4j:snmp4j:3.13.4")
    // Cliente SSH2 puro-Java, fork mantido do JSch (forca bruta SSH). BSD/ISC.
    implementation("com.github.mwiede:jsch:2.28.10")
}
