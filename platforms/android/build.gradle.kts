plugins {
    id("com.android.application") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.21"
}

android {
    namespace = "me.autoyou.connect"
    compileSdk = 35
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    defaultConfig {
        applicationId = "me.autoyou.connect.sample"
        minSdk = 26
        targetSdk = 35
    }
    sourceSets.getByName("main") {
        java.srcDir("autoyou-connect/src/main/kotlin")
        jniLibs.srcDir("autoyou-connect/src/main/jniLibs")
        assets.srcDir("autoyou-connect/src/main/assets")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("net.java.dev.jna:jna:5.14.0@aar")
}
