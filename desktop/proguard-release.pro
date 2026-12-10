# R8/ProGuard для релизной сборки десктопа (1.10.76).
#
# Зачем: в поставку попадали все ~2000 иконок material-icons-extended и весь код Compose, из которых
# приложение использует 96 иконок. Это самые большие jar'ы после Skiko и JRE.
#
# Правила намеренно осторожные: обфускации и оптимизации нет (ломать Compose перестановками опасно),
# только удаление неиспользуемого кода и классов.

-dontobfuscate
-dontoptimize
-dontpreverify

# Свой код не трогаем: он небольшой, а JNA-привязки ищут методы по именам в рантайме.
-keep class dev.warpscout.** { *; }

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

# Необязательные зависимости Compose/Skiko, которых нет в поставке.
-dontwarn **
-dontnote **
