#!/usr/bin/env python3
"""Собрать из кода текущей беты стабильную «1.10.51.bugfix» для ручной установки поверх 1.10.51.

Запускается только в CI (workflow stable51-bugfix) на чекауте ветки с бетой 1.10.52.11 и патчит
исключительно app/build.gradle.kts:

- канал: ``betaChannel = false`` — пакет ``dev.warpscout.app.tunnel`` (без «.beta»), имя
  «WilyScout», стабильный канал обновлений;
- ``versionCode`` 238 → 239: у релиза 1.10.51 был 225, так что поверх него сборка ставится как
  обновление; и она новее беты 1.10.52.11 (238), из чьего кода собрана;
- ``versionName`` → «1.10.51.bugfix»: видно в «Обновления и версия» и в шапке выгруженного
  журнала — по ней поддержка отличит эту сборку от обеих линеек;
- ``BUILD_REV`` → «stable51bugfix»: не-hex метка выключает в Updater.check ветку «пересборка того
  же тега» — иначе эта сборка предлагала бы человеку «обновиться» на СТАРЫЙ WilyScout-1.10.51.apk
  из релиза v1.10.51 (та же беда лечилась в stable50-vpnfix).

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
    replace_once(gradle, "versionCode = 238", "versionCode = 239")
    replace_once(gradle, 'versionName = "1.10.52.11"', 'versionName = "1.10.51.bugfix"')
    replace_once(
        gradle,
        'System.getenv("GITHUB_SHA")?.take(7) ?: "local"',
        '"stable51bugfix"',
    )


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
