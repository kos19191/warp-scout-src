#!/usr/bin/env bash
# Создать (или пересоздать) релиз и залить в него файлы каталога.
#
#   publish-release.sh <тег> <заголовок> <файл-с-описанием> <каталог-с-файлами>
#
# Требует GH_TOKEN с правами contents: write и SHA (коммит, на который ставим тег).
# Использует curl вместо `gh release create`: в этом репозитории gh получает
# 403 «Resource not accessible by integration» там, где тот же POST проходит.
set -uo pipefail

TAG="${1:?тег}"
TITLE="${2:?заголовок}"
NOTES_FILE="${3:?файл описания}"
ASSET_DIR="${4:?каталог с файлами}"
SHA="${SHA:?SHA}"
TOKEN="${GH_TOKEN:?GH_TOKEN}"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY}"
API="https://api.github.com/repos/$REPO"

auth=(-H "Authorization: token $TOKEN" -H "Accept: application/vnd.github+json")

# 1. Убрать прежний релиз (и его тег) — иначе create может отдать 422 «already_exists».
old_id=$(curl -s "${auth[@]}" "$API/releases/tags/$TAG" | jq -r '.id // empty')
if [ -n "${old_id:-}" ]; then
  echo "Удаляю прежний релиз $TAG (id=$old_id)"
  curl -s -X DELETE "${auth[@]}" "$API/releases/$old_id" >/dev/null
fi
curl -s -X DELETE "${auth[@]}" "$API/git/refs/tags/$TAG" >/dev/null

# 2. Создать релиз.
body=$(jq -n --arg tag "$TAG" --arg name "$TITLE" --arg sha "$SHA" \
  --rawfile notes "$NOTES_FILE" \
  '{tag_name: $tag, name: $name, body: $notes, target_commitish: $sha,
    draft: false, prerelease: true, make_latest: "false"}')

resp=$(curl -s -X POST "${auth[@]}" -d "$body" "$API/releases")
rel_id=$(echo "$resp" | jq -r '.id // empty')
if [ -z "${rel_id:-}" ]; then
  # Токен Actions иногда не может поставить тег на произвольный коммит (403 на
  # target_commitish). Тогда создаём релиз без цели: тег встанет на HEAD ветки
  # по умолчанию. Файлы релиза от этого не меняются.
  echo "Повтор без target_commitish (причина: $(echo "$resp" | jq -r '.message // "?"'))"
  body=$(echo "$body" | jq 'del(.target_commitish)')
  resp=$(curl -s -X POST "${auth[@]}" -d "$body" "$API/releases")
  rel_id=$(echo "$resp" | jq -r '.id // empty')
fi
if [ -z "${rel_id:-}" ]; then
  echo "::error::Не удалось создать релиз $TAG: $(echo "$resp" | tr '\n' ' ' | tail -c 400)"
  exit 1
fi
echo "Релиз $TAG создан (id=$rel_id)"

# 3. Залить файлы.
fail=0
shopt -s nullglob
files=("$ASSET_DIR"/*)
if [ ${#files[@]} -eq 0 ]; then
  echo "::error::В $ASSET_DIR нет файлов для загрузки"
  exit 1
fi
for f in "${files[@]}"; do
  [ -f "$f" ] || { echo "пропускаю $f (не файл)"; continue; }
  name=$(basename "$f")
  size=$(stat -c %s "$f")
  echo "Загружаю $name ($size Б)…"
  out=$(curl -s -X POST \
    -H "Authorization: token $TOKEN" \
    -H "Content-Type: application/octet-stream" \
    -H "Accept: application/vnd.github+json" \
    --data-binary "@$f" \
    "https://uploads.github.com/repos/$REPO/releases/$rel_id/assets?name=$name")
  state=$(echo "$out" | jq -r '.state // empty')
  if [ "$state" = "uploaded" ]; then
    echo "  ok: $name"
  else
    echo "::error::Не загрузился $name: $(echo "$out" | tr '\n' ' ' | tail -c 400)"
    fail=1
  fi
done

echo "--- итог релиза $TAG ---"
curl -s "${auth[@]}" "$API/releases/$rel_id" \
  | jq -r '"\(.tag_name) prerelease=\(.prerelease)", (.assets[] | "  \(.name) — \(.size) Б, \(.state)")'

exit "$fail"
