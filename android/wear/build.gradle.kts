plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.cpluspatch.wristauth"
    compileSdk { version = release(37) { minorApiLevel = 2 } }

    defaultConfig {
        // Same id as :mobile so the Data Layer pairs the two apps.
        applicationId = "com.cpluspatch.wristauth"
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        // play-services-basement pulls in fragment 1.1.0, but no Fragment class is used.
        disable += "InvalidFragmentVersionForActivityResult"
    }

    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation(project(":proto"))
    implementation(platform(libs.compose.bom))
    implementation(libs.activity.compose)
    implementation(libs.play.services.wearable)
    implementation(libs.wear.compose.material3)
}
