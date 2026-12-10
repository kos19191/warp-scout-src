#!/usr/bin/env bash
set +e
set -uo pipefail

PINNED="76b0e9eb5436d15108a044d8ee4b87b1ea80a5c059acdf59dd5a2dae6428dfb0"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/nonexistent}}"
APKSIGNER=$(find "$SDK/build-tools" -name apksigner -type f 2>/dev/null | sort | tail -1)
WORK="${RUNNER_TEMP:-/tmp}/restore-releases"
GH_REPO="${GH_REPO:-kos19191/warp-scout-src}"
fail=0
err() { echo "::error title=восстановление::$1"; fail=1; }

while read -r TAG RUN SHA ARTIFACT REST; do
  [ -n "${TAG:-}" ] || continue
  echo "::group::$TAG"
  if ! [[ "${RUN:-}" =~ ^[0-9]+$ && "${SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
    err "непонятная запись «$TAG ${RUN:-} ${SHA:-}»: формат «тег прогон полный-sha [артефакт]»"
    echo "::endgroup::"; continue
  fi

  KIND=android
  VERSION=""
  case "$TAG" in
    v*)
      if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-beta[0-9]+(-[0-9]+\.[0-9]+)?)?$ ]]; then
        err "неподдерживаемый тег Android-релиза: $TAG"; echo "::endgroup::"; continue
      fi
      VERSION="${TAG#v}"
      ARTIFACT="${ARTIFACT:-warpscout-debug-apk}"
      ;;
    netdiag-android)
      KIND=netdiag; VERSION=1.0.0
      ARTIFACT="${ARTIFACT:-WilyDiag-Android-APK}"
      ;;
    desktop-windows-preview)
      KIND=windows
      ARTIFACT="${ARTIFACT:-wilyscout-windows-x64}"
      ;;
    *)
      err "тег не в разрешённом списке восстановления: $TAG"; echo "::endgroup::"; continue
      ;;
  esac

  if gh release view "$TAG" >/dev/null 2>&1; then
    echo "::notice title=восстановление::$TAG уже опубликован — не меняю"
    echo "::endgroup::"; continue
  fi

  head=$(gh api "repos/$GH_REPO/actions/runs/$RUN" --jq '.head_sha' 2>/dev/null)
  if [ "$head" != "$SHA" ]; then
    err "$TAG: прогон $RUN собран из «${head:0:7}», а указан ${SHA:0:7}"
    echo "::endgroup::"; continue
  fi

  if [ "$KIND" = android ]; then
    built=$(gh api "repos/$GH_REPO/contents/app/build.gradle.kts?ref=$SHA" --jq '.content' 2>/dev/null \
      | base64 -d 2>/dev/null | grep -oP 'versionName\s*=\s*"\K[^"]+' | head -1)
    if [ "$built" != "$VERSION" ]; then
      err "$TAG: в коммите ${SHA:0:7} версия «$built», ожидалась «$VERSION»"
      echo "::endgroup::"; continue
    fi
  fi

  mkdir -p "$WORK"
  work="$WORK/$TAG"
  rm -rf "$work"
  mkdir -p "$work/in" "$work/out"
  if ! out=$(gh run download "$RUN" -n "$ARTIFACT" -D "$work/in" 2>&1); then
    err "$TAG: не скачался артефакт $ARTIFACT из прогона $RUN: ${out:0:180}"
    echo "::endgroup::"; continue
  fi

  # Ensure any existing tag points to the expected source commit. Windows preview is intentionally
  # allowed to keep its later preview tag; its original package artifact and source run are pinned above.
  target=(--target "$SHA")
  have=$(gh api "repos/$GH_REPO/git/ref/tags/$TAG" --jq '.object.sha' 2>/dev/null)
  if [[ "$have" =~ ^[0-9a-f]{40}$ ]]; then
    if [ "$have" != "$SHA" ]; then
      if [ "$KIND" = windows ]; then
        echo "Windows preview tag currently points at ${have:0:7}; retaining that preview tag for the recovered package"
      else
        parent=$(gh api "repos/$GH_REPO/git/commits/$have" --jq '.parents[0].sha' 2>/dev/null)
        if [ "$parent" != "$SHA" ]; then
          err "$TAG: существующий тег указывает на ${have:0:7}, ожидается ${SHA:0:7}"
          echo "::endgroup::"; continue
        fi
        echo "тег $TAG стоит на служебном коммите ${have:0:7} поверх ${SHA:0:7}"
      fi
    fi
    target=(--verify-tag)
  fi

  if [ "$KIND" = android ]; then
    scout=$(find "$work/in" -type f -iname '*scout*.apk' -print -quit)
    tunnel=$(find "$work/in" -type f -iname '*tunnel*.apk' -print -quit)
    if [ -n "$tunnel" ] && [ -z "$scout" ]; then
      cp "$tunnel" "$work/out/WilyScout-$VERSION.apk"
      APP_NAME=WilyScout
    elif [ -n "$scout" ] && [ -n "$tunnel" ]; then
      cp "$scout" "$work/out/WarpScout-$VERSION-scout.apk"
      cp "$tunnel" "$work/out/WarpScout-$VERSION-tunnel.apk"
      APP_NAME=WarpScout
    else
      err "$TAG: в артефакте $ARTIFACT не найдены ожидаемые scout/tunnel APK"
      echo "::endgroup::"; continue
    fi
  else
    APP_NAME=""
    while IFS= read -r -d '' file; do
      [ -f "$file" ] || continue
      case "$(basename "$file")" in
        SHA256SUMS.txt) ;;
        *) cp "$file" "$work/out/" ;;
      esac
    done < <(find "$work/in" -type f -print0)
    if ! find "$work/out" -type f | grep -q .; then
      err "$TAG: артефакт $ARTIFACT не содержит файлов"
      echo "::endgroup::"; continue
    fi
  fi

  (cd "$work/out" && sha256sum * > SHA256SUMS.txt)

  # Verify Android app signatures against the pinned certificate where apksigner is available.
  if [ "$KIND" = android ] && [ "$APP_NAME" = WilyScout ] && [ -n "$APKSIGNER" ]; then
    bad=0
    for apk in "$work"/out/*.apk; do
      if "$APKSIGNER" verify --print-certs "$apk" 2>&1 | grep -qi "$PINNED"; then
        echo "подпись совпадает с закреплённой: $(basename "$apk")"
      else
        err "$TAG: $(basename "$apk") подписан не закреплённым ключом"
        bad=1
      fi
    done
    [ "$bad" = 0 ] || { echo "::endgroup::"; continue; }
  fi

  if [ "$KIND" = android ]; then
    case "$VERSION" in
      *-beta10) summary="VPN-конфликт: остановка подбора/подключения без отключения чужого VPN; белые списки включены по умолчанию; обновлён выбор выхода по приложениям." ;;
      *-beta9) summary="Защита от конфликта VPN, диагностика автозапуска и улучшенная работа в фоне." ;;
      *-beta8) summary="Добавлен автоподъём туннеля после загрузки даже при предыдущем ручном отключении (настраиваемая опция)." ;;
      *-beta7) summary="Обновлён экран маршрута: запуск подбора с главного действия и упрощённая шапка." ;;
      *-beta6) summary="Обновлён дизайн «Премиум» и экран маршрута; подбор с экрана маршрута подключает автоматически." ;;
      1.10.48) summary="Переход к единой сборке WilyScout; сохранены данные и совместимость с tunnel-сборкой." ;;
      1.10.49) summary="Добавлены новые возможности второго выхода, обход DPI, прокси Telegram и обновлённая навигация." ;;
      1.10.50) summary="Стабильный WilyScout с актуальными настройками маршрутизации и обхода сетевых ограничений." ;;
      *) summary="Сборка WilyScout из исходного CI-прогона." ;;
    esac
    if [[ "$TAG" == *-beta* ]]; then
      TITLE="WilyScout $VERSION (бета)"
      NOTES=$(cat <<EOF
Бета-сборка **WilyScout $VERSION**.

$summary

Файл APK восстановлен из артефакта исходного успешного CI-прогона — без пересборки. APK и SHA-256 находятся ниже. Бета устанавливается рядом со стабильным приложением; Android допускает только один активный VPN.

Сборка: https://github.com/$GH_REPO/actions/runs/$RUN
EOF
)
      RELEASE_FLAGS=(--prerelease --latest=false)
    else
      TITLE="WilyScout $VERSION"
      NOTES=$(cat <<EOF
**WilyScout $VERSION — стабильный Android-релиз.**

$summary

Релиз восстановлен из APK-артефакта исходного успешного CI-прогона без пересборки. Единый APK для сборки tunnel: \`WilyScout-$VERSION.apk\` (Application ID \`dev.warpscout.app.tunnel\`). SHA-256 приложена в \`SHA256SUMS.txt\`.

Инструкции по установке, обновлению и резервному копированию — в [README](https://github.com/$GH_REPO/blob/main/README.md).

Исходный CI-прогон: https://github.com/$GH_REPO/actions/runs/$RUN
EOF
)
      RELEASE_FLAGS=(--latest=false)
    fi
  elif [ "$KIND" = netdiag ]; then
    TITLE="WilyDiag 1.0.0 (Android — диагностика Wi-Fi, Telegram, Meta, YouTube)"
    NOTES=$(cat <<EOF
Диагностическое Android-приложение **WilyDiag 1.0.0** для проверки Wi-Fi и мобильного интернета и поиска причин проблем с Telegram, Meta (WhatsApp, Instagram, Facebook) и YouTube.

Проверяет состояние Wi-Fi, IPv4/IPv6, MTU, системный DNS и Private DNS, HTTP-прокси, активный VPN и внешний выход; сравнивает системный DNS с DoH и проверяет доступность ресурсов, TCP, UDP, STUN и QUIC. После проверки можно экспортировать текстовый отчёт.

APK и SHA-256: \`WilyDiag-1.0.0.apk\` и \`SHA256SUMS.txt\`.

Восстановлено из исходного CI-артефакта: https://github.com/$GH_REPO/actions/runs/$RUN
EOF
)
    RELEASE_FLAGS=(--prerelease --latest=false)
  else
    zip=$(find "$work/out" -type f -iname '*.zip' -printf '%f\n' | head -1)
    msi=$(find "$work/out" -type f -iname '*.msi' -printf '%f\n' | head -1)
    version=$(printf '%s' "$zip" | sed -n 's/^WilyScout-\(.*\)-windows-x64-portable\.zip$/\1/p')
    TITLE="WilyScout Desktop $version (Windows)"
    NOTES=$(cat <<EOF
**WilyScout Desktop $version для Windows 10/11 x64.** Автоподбор точки Cloudflare WARP и профиля AmneziaWG, системный туннель, встроенный обход DPI и инструменты для Telegram.

Файлы: \`$zip\` (портативная версия), \`$msi\` (установщик), \`SHA256SUMS.txt\` (контрольные суммы).

Восстановлено из исходного CI-артефакта без пересборки: https://github.com/$GH_REPO/actions/runs/$RUN
EOF
)
    RELEASE_FLAGS=(--prerelease --latest=false)
  fi

  if [[ "$TAG" == "v1.10.50" ]]; then
    # The stable 1.10.50 release is the intended GitHub Latest after recovery.
    RELEASE_FLAGS=(--latest)
  fi

  if ! out=$(gh release create "$TAG" "$work/out"/* "${target[@]}" \
      --title "$TITLE" --notes "$NOTES" "${RELEASE_FLAGS[@]}" 2>&1); then
    err "$TAG: релиз не опубликован: ${out:0:240}"
    echo "::endgroup::"; continue
  fi
  echo "$out"
  assets=$(gh release view "$TAG" --json assets --jq '[.assets[].name] | join(", ")' 2>/dev/null)
  echo "::notice title=восстановление::$TAG восстановлен из прогона $RUN: $assets"
  echo "::endgroup::"
done < <(printf '%s\n' "${LIST:-}" | tr ',;' '\n\n')

latest=$(gh api "repos/$GH_REPO/releases/latest" --jq .tag_name 2>/dev/null)
echo "::notice title=восстановление::GitHub Latest сейчас: ${latest:-не определён}"
exit "$fail"
