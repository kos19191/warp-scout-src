# Локальные проверки без Gradle

Каталог для ручных проверок в среде без доступа к Maven Central (в CI сборка идёт обычным Gradle).

## Что здесь

- `stubs/` — минимальные заглушки BouncyCastle и сетевых интерфейсов ядра. Нужны только для
  `kotlinc` вне сборки; в исходники не входят (не лежат в `src/main`).
- `MasqueBehaviorCheck.kt` — автономная проверка профиля MASQUE и валидации (без JUnit).
- `settings_roundtrip_check.py` — проверяет, что каждое поле `DesktopSettings` пишется и
  читается в JSON настроек. Ловит забытые поля (в 1.10.56 так «потерялся» флаг приветствия).
- `CryptoCheck.kt` — ChaCha20-Poly1305: эталонный вектор RFC 8439, путь «в буфер» без
  аллокаций, битые теги, короткие пакеты. Ловит расхождения JCA и BouncyCastle.
- `WgCheck.kt` — транспортный пакет WireGuard: шифрование в буфер даёт байт-в-байт то же,
  что старый путь, плюс счётчик, окно повторов и битые теги.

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

```bash
# 4. Крипто и WireGuard
for t in CryptoCheck WgCheck QueueCheck TuneCheck TuneCheck2 DeadCheck; do
  /tmp/package/bin/kotlinc -jvm-target 17 -cp /tmp/out-core tools/localcheck/$t.kt -d /tmp/out-$t
  $JAVA_HOME/bin/java -cp /tmp/out-$t:/tmp/out-core:/tmp/package/lib/kotlin-stdlib.jar ${t}Kt
done
```

Compose- и JNA-зависимые части десктопа локально не собираются — их проверяет CI.

## Профили шума в тюнере (фаза 2)

`TuneCheck.kt` — 7 проверок `resolveActiveProfiles`: если единственный выбранный профиль
замерзает на сети, вместо него подставляются маскирующие (chrome/tls/quic). Раньше
`ifEmpty { requested }` возвращал ровно тот профиль, который только что признали мёртвым.

## Скан с маской и профили фазы 2 (beta4-5/4-6)

`TuneCheck2.kt` — 22 проверки: `maskPriority`, `preferredCoarseMask`, `secondaryCoarseMask`,
`resolvePhase2Profiles` (при мёртвом чистом WG и выбранном только `none` подставляется рабочая
маска из фазы 1) и `mergeCoarse` (лучший вердикт, затем меньший RTT).

## Мёртвый шум на этой сети (1.10.60)

`DeadCheck.kt` — 10 проверок `deadProfiles`/`workingMask`: профиль объявляется мёртвым,
только если проверен минимум на двух точках и ни одна не ответила, а с другим профилем
данные пошли. Проверяет и осторожные случаи (один ответ, одна точка, нет данных вообще).
