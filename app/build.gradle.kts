plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// libXray is downloaded from a pinned upstream release and SHA-256 checked.
// Build artifacts remain under app/build and are not committed to the repository.
val fetchLibXray by tasks.registering(Exec::class) {
    workingDir(rootProject.projectDir)
    commandLine("python3", "tools/fetch_libxray.py")
    inputs.file(rootProject.file("tools/fetch_libxray.py"))
    outputs.file(layout.buildDirectory.file("external/libXray.aar"))
}
val libXrayAar = files(layout.buildDirectory.file("external/libXray.aar")).builtBy(fetchLibXray)

// Канал сборки задаётся отдельно от номера: 1.10.52.8 — именно бета.
val betaChannel = true

android {
    namespace = "dev.warpscout.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.warpscout.app"
        minSdk = 26
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // 1.10.52.12: отзыв VPN называет виновника — различает «разрешение снято в настройках» и
        // «слот перехвачен извне» и перечисляет VPN-приложения на телефоне по имени.
        // 1.10.52.9: P0 — release-сборка в CI, P1 — кадры анимаций по Choreographer, P2 — снимок
        // состояния без чтения диска на главном потоке, подготовка подбора в фоне.
        // Номера 239 и 240 заняты стабильными bugfix-сборками 1.10.51.bugfix/1.10.51.1.
        versionCode = 250
        versionName = "1.10.52.21"
        // Номер сборки (короткий хеш коммита из CI): по этой метке в журнале видно, какая именно
        // сборка стоит на телефоне. Локально — «local».
        // С 1.10.41 каждая сборка для телефона получает НОВЫЙ номер версии. Пересборку с тем же
        // номером (тег переносится) телефон узнаёт только через GitHub API (см. Updater.check), а у
        // API без входа лимит — 60 запросов в час на адрес; через общие адреса Cloudflare/оператора
        // он обычно исчерпан, и запасная проверка по сайту видит «та же версия — обновлений нет».
        // Так доправки 1.10.40 до телефона и не дошли.
        buildConfigField(
            "String",
            "BUILD_REV",
            "\"" + (System.getenv("GITHUB_SHA")?.take(7) ?: "local") + "\""
        )
        // Бета задаётся betaChannel независимо от versionName. Ставится отдельным приложением рядом с
        // обычным («WilyScout β», applicationId с «.beta» на конце), обновляется только бетами из
        // пре-релизов и обычную версию на телефоне не трогает.
        buildConfigField("boolean", "BETA", betaChannel.toString())
    }

    val beta = betaChannel

    flavorDimensions += "mode"
    productFlavors {
        // С 1.10.48 сборка одна — tunnel, а приложение называется WilyScout (раньше — WarpScout;
        // сборки scout, открывавшейся расширенным экраном, больше нет: тот же вид — тумблером внизу
        // экрана). Идентификатор прежний — dev.warpscout.app.tunnel, ключ тот же, поэтому WilyScout
        // ставится поверх WarpScout (tunnel) как обновление, без потери настроек.
        create("tunnel") {
            dimension = "mode"
            buildConfigField("boolean", "TUNNEL_SUPPORTED", "true")
            // Открывается упрощённым экраном: кнопка подключения, резервная точка, проверка связи.
            buildConfigField("boolean", "DEFAULT_SIMPLE", "true")
            resValue("string", "app_name", if (beta) "WilyScout β" else "WilyScout")
            applicationIdSuffix = ".tunnel"
        }
    }

    signingConfigs {
        /**
         * Постоянный ключ подписи, лежащий в репозитории (`app/debug.keystore`).
         *
         * Android узнаёт приложение по подписи: если новый APK подписан другим ключом, обновление
         * не ставится — «Приложение не установлено», и человек вынужден удалять старое (теряя
         * настройки). Раньше ключ пытались фиксировать кешем GitHub Actions; кеш истекает после
         * недели без обращений, на следующей сборке создавался новый ключ — и обновление ломалось
         * ровно у того, кто обновляется раз в неделю. Теперь ключ в репозитории: подпись не
         * зависит ни от кеша, ни от раннера.
         *
         * Это тестовый ключ (не для магазина), пароль открыт так же, как он лежит в репозитории.
         */
        create("pinned") {
            val ks = file("debug.keystore")
            if (ks.exists()) {
                storeFile = ks
                storeType = "PKCS12"
                storePassword = System.getenv("WARPSCOUT_STOREPASS") ?: "warpscout"
                keyAlias = System.getenv("WARPSCOUT_KEYALIAS") ?: "warpscout"
                keyPassword = System.getenv("WARPSCOUT_KEYPASS") ?: "warpscout"
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            // Бета — отдельное приложение: «dev.warpscout.app.tunnel.beta» рядом с «dev.warpscout.app.tunnel».
            if (beta) applicationIdSuffix = ".beta"
            // Один и тот же ключ на всех сборках — иначе обновление «поверх» не ставится.
            if (file("debug.keystore").exists()) {
                signingConfig = signingConfigs.getByName("pinned")
            }
        }
        release {
            isMinifyEnabled = true
            // 1.10.52.9: неиспользуемые ресурсы выкидываем — в APK едет только нужное.
            isShrinkResources = true
            if (beta) applicationIdSuffix = ".beta"
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Подпись релиза — тот же закреплённый ключ (app/debug.keystore), что у debug-сборок:
            // иначе обновление «поверх» ранее установленных версий перестало бы ставиться.
            if (file("debug.keystore").exists()) {
                signingConfig = signingConfigs.getByName("pinned")
            }
        }
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        // Lint не должен ронять CI на предупреждениях: он у нас информационный.
        abortOnError = false
        warningsAsErrors = false
    }

    packaging {
        // Compress native libraries in the download. Android extracts the matching ABI on install;
        // this reduces APK transfer size, not necessarily installed storage usage.
        jniLibs.useLegacyPackaging = true
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        resources.excludes += "/META-INF/DEPENDENCIES"
        resources.excludes += "/META-INF/versions/9/OSGI-INF/MANIFEST.MF"
    }

    sourceSets {
        getByName("main") { java.srcDirs("src/main/kotlin") }
        // Туннель (сервис, плитка, автоподъём): код и манифест — из src/tunnel. С 1.10.48 сборка
        // одна (tunnel); у прежней scout здесь была та же привязка к src/tunnel.
        getByName("tunnel") { java.srcDirs("src/tunnel/kotlin") }
    }
}

dependencies {
    implementation(project(":core"))
    implementation(libXrayAar)
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    // OkHttp убран в 1.10.52.9: он нужен был только MASQUE H2/TCP, а тот выключен в beta4-10.44
    // (сеть режет TLS до Cloudflare), а в 52.9 его закомментированные файлы удалены из дерева —
    // они остались в истории git. Минус ~1,5–2 МБ в APK.
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.2.0")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
}
