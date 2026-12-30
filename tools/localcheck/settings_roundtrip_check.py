#!/usr/bin/env python3
"""Проверка, что каждое поле DesktopSettings сохраняется и загружается.

Повод: в 1.10.56 три поля (welcomeShown, masqueEnabled, masqueProfileJson) добавили
в модель настроек, но не в JSON-сериализацию. Из-за этого окно приветствия всплывало
при каждом запуске, а профиль MASQUE терялся при перезапуске. Тест ловит такой разрыв.
"""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
settings_src = (root / "desktop/src/main/kotlin/dev/warpscout/desktop/storage/DesktopSettings.kt").read_text(encoding="utf-8")
store_src = (root / "desktop/src/main/kotlin/dev/warpscout/desktop/storage/DesktopStore.kt").read_text(encoding="utf-8")

block = settings_src[settings_src.index("data class DesktopSettings("):]
fields = re.findall(r"^\s+val (\w+)\s*:", block, re.M)

save_part = store_src[store_src.index("fun settingsToJson"):store_src.index("fun settingsFromJson")]
load_part = store_src[store_src.index("fun settingsFromJson"):]

missing_save = [f for f in fields if f'"{f}"' not in save_part]
missing_load = [f for f in fields if f not in load_part]

print(f"полей в DesktopSettings: {len(fields)}")
print("не сохраняются в JSON:", ", ".join(missing_save) if missing_save else "нет")
print("не читаются из JSON:", ", ".join(missing_load) if missing_load else "нет")

if missing_save or missing_load:
    sys.exit(1)
print("OK: каждое поле сохраняется и восстанавливается")
