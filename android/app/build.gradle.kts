plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.plaude.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.plaude.archiver"
        minSdk = 29          // Android 10: MediaStore Downloads, ChaCha20-Poly1305 in the platform
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    signingConfigs {
        // A fixed key, so each new APK installs over the last one and keeps your sign-in.
        // CI writes it from the ANDROID_KEYSTORE_B64 secret; without it the usual debug key is used.
        create("stable") {
            val ks = rootProject.file("keystore/plaude.jks")
            if (ks.exists()) {
                storeFile = ks
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: "plaude-archiver"
                keyAlias = "plaude"
                keyPassword = System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: "plaude-archiver"
            }
        }
    }

    buildTypes {
        debug {
            if (rootProject.file("keystore/plaude.jks").exists()) signingConfig = signingConfigs.getByName("stable")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation(project(":core"))
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
}
