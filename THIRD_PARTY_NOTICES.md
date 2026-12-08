# Сторонние материалы и лицензии

Код проекта распространяется по MIT (см. `LICENSE`). Ниже — всё, что лежит в репозитории или
подключается как зависимость и **не** покрывается MIT.

## 1. Справочные копии в `docs/vendor-reference/`

Эти файлы не компилируются, не линкуются и не входят в APK — это первоисточники, по которым
сверялся протокольный слой. Подробности и команды обновления — в
`docs/vendor-reference/README.md`.

| Файлы | Источник | Лицензия |
|---|---|---|
| `noise.c`, `send.c`, `recv.c`, `cookie.c`, `messages.h` | `drivers/net/wireguard/`, ядро Linux (torvalds/linux) | GPL-2.0, © Jason A. Donenfeld |
| `wg.html` | https://www.wireguard.com/protocol/ | CC BY-SA 4.0 |
| `xch.txt` | `draft-irtf-cfrg-xchacha` (IETF) | свободный документ IETF |
| `script.js`, `quic.js` | публичная страница генератора WARP (warp-generation.github.io) | публично доступно; взяты только параметры (пулы подсетей/портов, шаблоны конфигов) |

GPL-2.0 распространяется **только** на перечисленные файлы ядра и не «заражает» MIT-код проекта:
он не линкуется с ними и не является производной работой (использование как справочной
документации). Если вы переиспользуете этот репозиторий целиком, учитывайте смешанный состав.

## 2. Зависимости сборки

| Компонент | Где объявлена | Лицензия |
|---|---|---|
| BouncyCastle (`bcprov-jdk18on`) | `core/build.gradle.kts` — X25519 и ChaCha20-Poly1305 | Bouncy Castle License (MIT-подобная) |
| Kotlin stdlib, Kotlin Gradle plugin | `build.gradle.kts` | Apache-2.0 |
| Android Gradle Plugin, AndroidX (core-ktx, appcompat, constraintlayout, work-runtime), Material Components | `app/build.gradle.kts` | Apache-2.0 |

BLAKE2s реализован в проекте самостоятельно (`core/.../crypto/Blake2s.kt`); AES-GCM/AES-ECB и
HMAC-SHA256 берутся из стандартного JCA (`javax.crypto`), то есть из платформы Android/JDK.

## 3. Monocypher (OpenWrt-демон)

| Файлы | Источник | Лицензия |
|---|---|---|
| `openwrt/third_party/monocypher/monocypher.{c,h}`, `LICENCE.md`, `AUTHORS.md` | https://monocypher.org (v4.0.3) | dual: BSD-2-Clause **или** CC0-1.0 (на выбор пользователя) |

Monocypher линкуется только в бинарь `wilyscoutd` (OpenWrt-пакет) и не участвует в
сборке Android/десктопного приложения. BLAKE2s в OpenWrt-версии реализован самостоятельно
(`openwrt/src/blake2s.{c,h}`), как и в Kotlin-ядре.

## 4. Товарные знаки

Cloudflare, WARP, WireGuard, AmneziaVPN упомянуты как названия сервисов и протоколов. Проект
не аффилирован ни с Cloudflare, ни с командой WireGuard, ни с AmneziaVPN.
