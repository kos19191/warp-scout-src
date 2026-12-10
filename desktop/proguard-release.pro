# R8/ProGuard для релизной сборки десктопа (1.10.76, доработано в 1.10.77).
#
# Зачем: в поставку попадали все ~2000 иконок material-icons-extended и весь код Compose, из которых
# приложение использует 96 иконок. Это самые большие jar'ы после Skiko и JRE.
#
# 1.10.77: к удалению неиспользуемого кода добавлено переименование (`-obfuscate`). Поведение не
# меняется — только имена классов и полей; минус заметная часть от собственного кода и библиотек.
# Оптимизации (`-optimize`) по-прежнему выключены: переставлять код Compose рискованно.
# Всё, к чему обращаются по имени (JNA, Skiko, рефлексия Compose, корутины, JSON настроек, точки
# входа), сохранено ниже — это обязательное условие такой сборки.

-obfuscate
-dontoptimize
-dontpreverify

# Имена, которые попадают в журнал и отчёты (`e.javaClass.simpleName`), оставляем читаемыми.
-keepnames class dev.warpscout.core.**
-keepnames class dev.warpscout.desktop.tunnel.**
-keepnames class dev.warpscout.desktop.engine.**

# Свой код сохраняем от переименования полей/методов, к которым есть обращения по строке:
# ключи настроек в JSON, имена потоков, названия профилей шума и пресетов.
-keep class dev.warpscout.desktop.storage.** { *; }
-keepclassmembers enum dev.warpscout.** { *; }
-keepclassmembers class * {
    @kotlin.jvm.JvmStatic <methods>;
}
-keep class dev.warpscout.desktop.MainKt { *; }

# JNA: интерфейсы биндингов вызываются через рефлексию/прокси — имена и сигнатуры обязаны остаться.
-keep class com.sun.jna.** { *; }
-keep interface com.sun.jna.** { *; }
-keepclassmembers class * implements com.sun.jna.Library { *; }
-keepclassmembers class * implements com.sun.jna.platform.win32.WinDef { *; }

# Skiko: нативные методы и классы, к которым обращается JVM по именам.
-keep class org.jetbrains.skiko.** { *; }

# Compose runtime: часть вызовов идёт через сгенерированные классы и рефлексию.
-keep class androidx.compose.runtime.** { *; }
-keep class androidx.compose.ui.platform.** { *; }
-keepclassmembers class * {
    @androidx.compose.runtime.Composable <methods>;
}

# Kotlin-метаданные нужны для рефлексии корутин и проверок типов.
-keep class kotlin.Metadata { *; }
-keep class kotlin.coroutines.** { *; }

# Ресурсы, которые читаются по имени из classpath.
-keep class **.R { *; }
-keepclassmembers class ** {
    public static <fields>;
}

# Точки входа и всё, что вызывается из JNA/Skiko только по имени.
-keepclasseswithmembers class * {
    native <methods>;
}
-keepclassmembers class * implements java.lang.Runnable { void run(); }
-keepclassmembers class dev.warpscout.** {
    *** Companion;
}

# Необязательные зависимости Compose/Skiko, которых нет в поставке.
-dontwarn **
-dontnote **

# Карта классов — чтобы разбирать стектрейсы из журнала пользователя после переименования.
-printmapping build/outputs/mapping/release/mapping.txt
