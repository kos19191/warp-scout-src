# BouncyCastle отрабатывает по имени класса — не вырезать и не переименовывать.
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-dontwarn javax.naming.**
-dontwarn java.awt.**

# Go mobile bindings are accessed from native code; retain their names and methods.
-keep class libXray.** { *; }
-keep class go.** { *; }
