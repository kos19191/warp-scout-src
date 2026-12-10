#!/usr/bin/env python3
"""Собрать из кода текущей беты стабильную «1.10.51.1» (bugfix для линейки 1.10.51).

Запускается только в CI (workflow stable51-bugfix) на чекауте ветки с бетой 1.10.52.11 и патчит
исключительно app/build.gradle.kts:

- канал: ``betaChannel = false`` — пакет ``dev.warpscout.app.tunnel`` (без «.beta»), имя
  «WilyScout», стабильный канал обновлений;
- ``versionCode`` 238 → 240: у релиза 1.10.51 был 225, у ручной сборки «1.10.51.bugfix» — 239,
  так что поверх обеих ставится как обновление;
- ``versionName`` → «1.10.51.1»: номер должен ТОЧНО совпадать с версией тега релиза — апдейтер
  сравнивает их строки (Updater.compareVersions), иначе свежая сборка предлагала бы «обновиться»
  сама на себя. А «1.10.51.1» > «1.10.51», поэтому кнопка «Проверить обновления» в 1.10.51
  предлагает эту сборку сама;
- ``BUILD_REV`` → «stable51bugfix»: не-hex метка выключает в Updater.check ветку «пересборка того
  же тега» — иначе сборка предлагала бы «обновиться» на тот же APK из релиза (та же беда
  лечилась в stable50-vpnfix).

Все замены строгие: якорь обязан встречаться ровно один раз, иначе сборка должна упасть здесь,
а не уехать на телефоны с неверной меткой.
"""
from __future__ import annotations

import sys
from pathlib import Path


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{path}: expected one patch anchor, found {count}: {old[:90]!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def main(root: Path) -> None:
    gradle = root / "app/build.gradle.kts"
    text = gradle.read_text(encoding="utf-8")
    if 'versionName = "1.10.52.11"' not in text:
        raise SystemExit("refusing to patch: checkout is not beta 1.10.52.11")
    if "val betaChannel = true" not in text:
        raise SystemExit("refusing to patch: betaChannel anchor not found")

    replace_once(gradle, "val betaChannel = true", "val betaChannel = false")
    replace_once(gradle, "versionCode = 238", "versionCode = 240")
    replace_once(gradle, 'versionName = "1.10.52.11"', 'versionName = "1.10.51.1"')
    replace_once(
        gradle,
        'System.getenv("GITHUB_SHA")?.take(7) ?: "local"',
        '"stable51bugfix"',
    )


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
