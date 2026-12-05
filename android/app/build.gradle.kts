plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val spmAbi = (findProperty("spmAbi") as String?)?.trim()?.lowercase() ?: "arm64"
val activeAbiFilters = when (spmAbi) {
    "all" -> listOf("arm64-v8a", "armeabi-v7a", "x86_64")
    else -> listOf("arm64-v8a")
}

android {
    namespace = "com.pavelstsefanovich.simplepasswordmanager"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.pavelstsefanovich.simplepasswordmanager"
        minSdk = 26
        targetSdk = 35
        versionCode = 20000
        versionName = "2.0.0"

        ndk {
            abiFilters += activeAbiFilters
        }

        buildConfigField("String", "HOME_PAGE", "\"https://github.com/PavelStsefanovich/password-manager\"")
        buildConfigField("String", "APP_DISPLAY_NAME", "\"Simple Password Manager\"")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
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
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(files("libs/vault.aar"))

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.biometric:biometric:1.1.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
