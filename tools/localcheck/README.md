# Локальные проверки без Gradle

Каталог для ручных проверок в среде без доступа к Maven Central (в CI сборка идёт обычным Gradle).

## Что здесь

- `stubs/` — минимальные заглушки BouncyCastle и сетевых интерфейсов ядра. Нужны только для
  `kotlinc` вне сборки; в исходники не входят (не лежат в `src/main`).
- `MasqueBehaviorCheck.kt` — автономная проверка профиля MASQUE и валидации (без JUnit).
- `settings_roundtrip_check.py` — проверяет, что каждое поле `DesktopSettings` пишется и
  читается в JSON настроек. Ловит забытые поля (в 1.10.56 так «потерялся» флаг приветствия).

## Как повторить

```bash
# JDK 17 и kotlinc 2.0.21 (без Maven Central)
pip download --no-deps -d /tmp/jdk17 jdk4py==17.0.9.2 && unzip -o /tmp/jdk17/*.whl -d /tmp/jdk17x
npm pack kotlin-compiler@2.0.21 --pack-destination /tmp && tar xzf /tmp/kotlin-compiler-2.0.21.tgz -C /tmp

export JAVA_HOME=/tmp/jdk17x/jdk4py/java-runtime

# 1. Ядро (нужны заглушки BC)
/tmp/package/bin/kotlinc -jvm-target 17 \
  $(git ls-files 'core/src/main/kotlin/**/*.kt') tools/localcheck/stubs/bc/*.kt -d /tmp/out-core

# 2. Поведение MASQUE
/tmp/package/bin/kotlinc -jvm-target 17 -cp /tmp/out-core \
  tools/localcheck/MasqueBehaviorCheck.kt -d /tmp/out-check
$JAVA_HOME/bin/java -cp /tmp/out-check:/tmp/out-core:/tmp/package/lib/kotlin-stdlib.jar MasqueBehaviorCheckKt
```

```bash
# 3. Настройки: каждое поле сохраняется и читается
python3 tools/localcheck/settings_roundtrip_check.py
```

Compose- и JNA-зависимые части десктопа локально не собираются — их проверяет CI.
