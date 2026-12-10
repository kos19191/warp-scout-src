#!/usr/bin/env python3
"""Применяет пользовательский макет из WilyScout UI Studio (`ui-studio/saved-layout.json`)
к Android-ресурсам (`app/src/main/res/values/strings.xml` и `app/src/main/res/layout/*.xml`).

Создан для того, чтобы любой, кто форкнул или собирает WilyScout для себя (локально или
через GitHub Actions), мог визуально перестроить меню, вкладки и тексты в браузере и
получить собственный APK без ручной правки XML.

Безопасность для ViewBinding и Kotlin:
- Ни один `@+id/...` не удаляется и не меняет Java-тип (скрытые элементы получают
  `android:visibility="gone"`), поэтому `ActivityMainBinding` и `android_stub_check.py`
  остаются валидными.
- Форматные строки (`%1$s`, `%1$d` и т.п.) защищены от случайной поломки: если новый текст
  потерял спецификаторы формата, строка пропускается с предупреждением.

Использование:
    python3 tools/apply_ui_layout.py ui-studio/saved-layout.json
    python3 tools/apply_ui_layout.py ui-studio/saved-layout.json --dry-run
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID_NS = "http://schemas.android.com/apk/res/android"
APP_NS = "http://schemas.android.com/apk/res-auto"
TOOLS_NS = "http://schemas.android.com/tools"
A = f"{{{ANDROID_NS}}}"

ET.register_namespace("android", ANDROID_NS)
ET.register_namespace("app", APP_NS)
ET.register_namespace("tools", TOOLS_NS)

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "app/src/main/res"
STRINGS_XML = RES / "values/strings.xml"
LAYOUT_DIR = RES / "layout"

# Соответствие между id экрана (page*) и кнопкой нижней панели навигации (#navBar)
PAGE_TO_NAV_IDS: dict[str, list[str]] = {
    "pageStart": ["nav_start"],
    "pageScan": ["nav_scan"],
    "pageApps": ["nav_apps"],
    "pageBypass": ["nav_bypass"],
    "pageConfig": ["nav_settings", "nav_config"],
    "pageLog": ["nav_log"],
}

# Парные заголовки и тела аккордеонов (перемещаются и скрываются вместе)
ACCORDION_PAIRS: dict[str, str] = {
    "groupConnHead": "groupConnBody",
    "groupExportHead": "groupExportBody",
    "groupBackupHead": "groupBackupBody",
    "groupUpdatesHead": "groupUpdatesBody",
    "groupThemeHead": "groupThemeBody",
    "groupResetHead": "groupResetBody",
    "groupAutoHead": "groupAutoBody",
    "bypassAvailHead": "bypassAvailBody",
    "bypassDpiHead": "bypassDpiBody",
    "bypassTgHead": "bypassTgBody",
    "bypassSecondHead": "bypassSecondBody",
    "appsListHead": "appsListBody",
}

FMT_RE = re.compile(r"%(?:\d+\$)?[-+# 0,(]*\d*(?:\.\d+)?[a-zA-Z]")


def format_placeholders(text: str) -> list[str]:
    return FMT_RE.findall(text or "")


def escape_android_string(text: str) -> str:
    """Экранирует строку для Android `strings.xml` (сохраняя переносы строк как \\n)."""
    s = text.replace("\\", "\\\\")
    s = s.replace("\r\n", "\n").replace("\n", "\\n")
    s = s.replace("'", "\\'").replace('"', '\\"')
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if s.startswith("?") or s.startswith("@"):
        s = "\\" + s
    return s


def strip_id(raw: str | None) -> str | None:
    if not raw:
        return None
    for prefix in ("@+id/", "@id/"):
        if raw.startswith(prefix):
            return raw[len(prefix):]
    return raw


def walk_nodes(nodes: list[dict], parent: dict | None = None):
    for node in nodes:
        yield node, parent
        children = node.get("children") or []
        if children:
            yield from walk_nodes(children, node)


def apply_strings(layout: dict, dry_run: bool) -> tuple[int, list[str]]:
    """Обновляет изменённые строки в `app/src/main/res/values/strings.xml`."""
    if not STRINGS_XML.exists():
        return 0, [f"Не найден {STRINGS_XML.relative_to(ROOT)}"]

    desired: dict[str, str] = {}
    if layout.get("brandTitle"):
        desired["simple_brand"] = str(layout["brandTitle"])
    if layout.get("statusBarTitle"):
        desired["conn_off"] = str(layout["statusBarTitle"])

    for node, _ in walk_nodes(layout.get("screens") or []):
        skey = node.get("stringKey")
        if skey and isinstance(node.get("title"), str) and node["title"].strip():
            desired[skey] = node["title"]
        subkey = node.get("subtitleKey")
        if subkey and isinstance(node.get("subtitle"), str) and node["subtitle"].strip():
            desired[subkey] = node["subtitle"]

    content = STRINGS_XML.read_text(encoding="utf-8")
    tree = ET.fromstring(content)
    existing: dict[str, str] = {}
    for el in tree.findall("string"):
        name = el.attrib.get("name")
        if name:
            existing[name] = "".join(el.itertext())

    updated = 0
    notes: list[str] = []
    new_content = content

    for key, new_val in desired.items():
        if key not in existing:
            continue
        old_val = existing[key]
        if old_val.strip() == new_val.strip():
            continue

        old_fmt = format_placeholders(old_val)
        new_fmt = format_placeholders(new_val)
        if old_fmt and old_fmt != new_fmt:
            notes.append(
                f"Пропущена строка @string/{key}: форматные аргументы {old_fmt} не совпадают с {new_fmt}"
            )
            continue

        escaped = escape_android_string(new_val)
        pattern = re.compile(
            rf'(<string\b[^>]*\bname="{re.escape(key)}"[^>]*>)(.*?)(</string>)',
            re.DOTALL,
        )
        replaced, count = pattern.subn(lambda m: f"{m.group(1)}{escaped}{m.group(3)}", new_content, count=1)
        if count == 1 and replaced != new_content:
            new_content = replaced
            updated += 1
            notes.append(f'@string/{key}: «{old_val.strip()[:40]}» → «{new_val.strip()[:40]}»')

    if updated > 0:
        # Проверяем, что XML остался валидным
        ET.fromstring(new_content)
        if not dry_run:
            STRINGS_XML.write_text(new_content, encoding="utf-8")

    return updated, notes


def build_parent_map(root: ET.Element) -> dict[ET.Element, ET.Element]:
    pmap: dict[ET.Element, ET.Element] = {}
    for parent in root.iter():
        for child in parent:
            pmap[child] = parent
    return pmap


def build_id_map(root: ET.Element) -> dict[str, ET.Element]:
    imap: dict[str, ET.Element] = {}
    for el in root.iter():
        eid = strip_id(el.attrib.get(A + "id"))
        if eid:
            imap[eid] = el
    return imap


def is_descendant(ancestor: ET.Element, node: ET.Element, parent_map: dict[ET.Element, ET.Element]) -> bool:
    cur = node
    while cur in parent_map:
        cur = parent_map[cur]
        if cur is ancestor:
            return True
    return False


def resolve_container_el(android_id: str, id_map: dict[str, ET.Element]) -> ET.Element | None:
    """Возвращает реальный LinearLayout-контейнер, куда можно вкладывать дочерние View."""
    # Если это заголовок аккордеона — вкладываем в его *Body
    if android_id in ACCORDION_PAIRS:
        body_id = ACCORDION_PAIRS[android_id]
        if body_id in id_map:
            return id_map[body_id]

    el = id_map.get(android_id)
    if el is None:
        return None

    tag = el.tag.split(".")[-1]
    # ScrollView / NestedScrollView / MaterialCardView содержат единственный LinearLayout внутри
    if tag in ("ScrollView", "NestedScrollView", "MaterialCardView"):
        for ch in el:
            if ch.tag.split(".")[-1] == "LinearLayout":
                return ch
        return None
    if tag == "LinearLayout":
        return el
    return None


def apply_activity_main(layout: dict, dry_run: bool) -> tuple[int, list[str]]:
    """Применяет порядок вкладок, перенос блоков/аккордеонов и скрытие элементов в activity_main.xml."""
    path = LAYOUT_DIR / "activity_main.xml"
    if not path.exists():
        return 0, []

    tree = ET.parse(path)
    root = tree.getroot()
    id_map = build_id_map(root)
    parent_map = build_parent_map(root)
    changes = 0
    notes: list[str] = []

    screens = layout.get("screens") or []

    # 1. Порядок кнопок в нижней панели #navBar
    nav_bar = id_map.get("navBar")
    if nav_bar is not None:
        tab_screens = [s for s in screens if s.get("screenRole") == "tab"]
        desired_nav_els: list[ET.Element] = []
        for sc in tab_screens:
            aid = sc.get("androidId") or ""
            for nav_id in PAGE_TO_NAV_IDS.get(aid, []):
                if nav_id in id_map and id_map[nav_id] in list(nav_bar):
                    desired_nav_els.append(id_map[nav_id])
                    break
            # Если вкладка скрыта — скрываем и её кнопку в navBar
            if sc.get("hidden"):
                for nav_id in PAGE_TO_NAV_IDS.get(aid, []):
                    if nav_id in id_map:
                        if id_map[nav_id].attrib.get(A + "visibility") != "gone":
                            id_map[nav_id].attrib[A + "visibility"] = "gone"
                            changes += 1
                            notes.append(f"Скрыта вкладка в navBar: #{nav_id}")

        current_children = list(nav_bar)
        remaining = [c for c in current_children if c not in desired_nav_els]
        new_order = desired_nav_els + remaining
        if desired_nav_els and new_order != current_children:
            for c in current_children:
                nav_bar.remove(c)
            for c in new_order:
                nav_bar.append(c)
            changes += 1
            order_ids = [strip_id(c.attrib.get(A + "id")) or c.tag for c in new_order]
            notes.append(f"Новый порядок вкладок в #navBar: {' → '.join(order_ids)}")

    # 2. Перемещение блоков/аккордеонов между вкладками и внутрь других аккордеонов
    for node, parent in walk_nodes(screens):
        if parent is None:
            continue
        node_aid = node.get("androidId")
        parent_aid = parent.get("androidId")
        if not node_aid or not parent_aid:
            continue
        if node_aid not in id_map:
            continue

        src_el = id_map[node_aid]
        target_container = resolve_container_el(parent_aid, id_map)
        if target_container is None:
            continue

        # Обновляем parent_map на случай прошлых перемещений
        parent_map = build_parent_map(root)
        cur_parent = parent_map.get(src_el)
        if cur_parent is None or cur_parent is target_container:
            continue
        if src_el is target_container or is_descendant(src_el, target_container, parent_map):
            continue

        # Переносим только крупные самостоятельные блоки (аккордеоны, карточки, секции, кнопки, тумблеры)
        pair_body_id = ACCORDION_PAIRS.get(node_aid)
        pair_body_el = id_map.get(pair_body_id) if pair_body_id else None

        cur_parent.remove(src_el)
        target_container.append(src_el)
        if pair_body_el is not None:
            body_parent = parent_map.get(pair_body_el)
            if body_parent is not None and not is_descendant(pair_body_el, target_container, parent_map):
                body_parent.remove(pair_body_el)
                target_container.append(pair_body_el)

        changes += 1
        notes.append(f"Перенесён блок #{node_aid} → внутрь #{parent_aid}")

    # 3. Скрытие элементов с hidden: true
    for node, _ in walk_nodes(screens):
        if not node.get("hidden"):
            continue
        aid = node.get("androidId")
        if not aid or aid not in id_map:
            continue
        el = id_map[aid]
        if el.attrib.get(A + "visibility") != "gone":
            el.attrib[A + "visibility"] = "gone"
            changes += 1
            notes.append(f"Скрыт элемент #{aid} (visibility=gone)")
        body_id = ACCORDION_PAIRS.get(aid)
        if body_id and body_id in id_map:
            id_map[body_id].attrib[A + "visibility"] = "gone"

    if changes > 0:
        ET.indent(tree, space="    ")
        xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        ET.fromstring(xml_bytes)  # sanity check
        if not dry_run:
            path.write_bytes(xml_bytes + b"\n")

    return changes, notes


def apply_other_layouts(layout: dict, dry_run: bool) -> tuple[int, list[str]]:
    """Применяет скрытие элементов в layout_simple.xml и screen_route.xml (если они есть)."""
    total = 0
    notes: list[str] = []
    hidden_ids = {
        n["androidId"]
        for n, _ in walk_nodes(layout.get("screens") or [])
        if n.get("hidden") and n.get("androidId")
    }
    if not hidden_ids:
        return 0, notes

    for fname in ("layout_simple.xml", "screen_route.xml"):
        path = LAYOUT_DIR / fname
        if not path.exists():
            continue
        tree = ET.parse(path)
        root = tree.getroot()
        id_map = build_id_map(root)
        changed = 0
        for aid in sorted(hidden_ids):
            if aid in id_map and id_map[aid].attrib.get(A + "visibility") != "gone":
                id_map[aid].attrib[A + "visibility"] = "gone"
                changed += 1
                notes.append(f"{fname}: скрыт #{aid}")
        if changed > 0:
            ET.indent(tree, space="    ")
            xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
            ET.fromstring(xml_bytes)
            if not dry_run:
                path.write_bytes(xml_bytes + b"\n")
            total += changed
    return total, notes


def decode_data_url(data_url: str) -> tuple[str, bytes] | None:
    if not isinstance(data_url, str) or not data_url.startswith("data:"):
        return None
    m = re.match(r"^data:([^;]+);base64,(.+)$", data_url, re.DOTALL)
    if not m:
        return None
    try:
        return m.group(1), base64.b64decode(m.group(2))
    except Exception:
        return None


def apply_visuals(layout: dict, dry_run: bool) -> tuple[int, list[str]]:
    """Применяет загруженные картинки (логотип, щит), цвета акцента и сохраняет конфиг анимаций."""
    changes = 0
    notes: list[str] = []

    media = layout.get("media") or {}
    anims = layout.get("animations") or {}

    # 1. Заменяем растровые PNG-ресурсы, если пользователь загрузил свой логотип или щит
    image_targets = [
        ("logoImage", "ic_fox_logo.png"),
        ("shieldImage", "ic_fox_shield.png"),
    ]
    drawable_dirs = [
        RES / d
        for d in ("drawable-mdpi", "drawable-hdpi", "drawable-xhdpi", "drawable-xxhdpi", "drawable-xxxhdpi")
        if (RES / d).is_dir()
    ]
    for field, filename in image_targets:
        decoded = decode_data_url(media.get(field) or "")
        if not decoded:
            continue
        mime, raw_bytes = decoded
        if "png" not in mime and "jpeg" not in mime and "webp" not in mime:
            notes.append(f"Пропущен {filename}: формат {mime} требует конвертации в PNG")
            continue
        written = 0
        for ddir in drawable_dirs:
            target = ddir / filename
            if target.exists():
                if not dry_run:
                    target.write_bytes(raw_bytes)
                written += 1
        if written > 0:
            changes += 1
            notes.append(f"Заменена картинка {filename} в {written} папках drawable-*")

    # 2. Обновляем акцентные цвета в colors.xml, если заданы свои цвета анимации
    accent = anims.get("accentOverride")
    partner = anims.get("partnerOverride")
    hex_re = re.compile(r"^#[0-9a-fA-F]{6}$")
    if (accent and hex_re.match(accent)) or (partner and hex_re.match(partner)):
        for cpath in (RES / "values/colors.xml", RES / "values-night/colors.xml"):
            if not cpath.exists():
                continue
            txt = cpath.read_text(encoding="utf-8")
            updated_txt = txt
            if accent and hex_re.match(accent):
                for cname in ("orb_accent", "prem_accent", "colorPrimary"):
                    updated_txt = re.sub(
                        rf'(<color\s+name="{cname}">)#[0-9a-fA-F]{{6,8}}(</color>)',
                        rf"\g<1>{accent.upper()}\g<2>",
                        updated_txt,
                    )
            if partner and hex_re.match(partner):
                for cname in ("prem_accent_light",):
                    updated_txt = re.sub(
                        rf'(<color\s+name="{cname}">)#[0-9a-fA-F]{{6,8}}(</color>)',
                        rf"\g<1>{partner.upper()}\g<2>",
                        updated_txt,
                    )
            if updated_txt != txt:
                ET.fromstring(updated_txt)
                if not dry_run:
                    cpath.write_text(updated_txt, encoding="utf-8")
                changes += 1
                notes.append(f"Обновлены цвета акцента в {cpath.relative_to(ROOT)}")

    # 3. Сохраняем конфиг анимаций и медиа-параметров в assets/ui_studio_visuals.json
    if anims or media:
        assets_dir = ROOT / "app/src/main/assets"
        payload = {
            "animations": anims,
            "media": {k: v for k, v in media.items() if not (isinstance(v, str) and v.startswith("data:"))},
            "hasCustomLogo": bool(media.get("logoImage")),
            "hasCustomShield": bool(media.get("shieldImage")),
            "hasCustomOrbCenter": bool(media.get("orbCenterImage")),
            "hasCustomBackground": bool(media.get("backgroundImage")),
        }
        if not dry_run:
            assets_dir.mkdir(parents=True, exist_ok=True)
            (assets_dir / "ui_studio_visuals.json").write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        changes += 1
        notes.append("Сохранена конфигурация анимаций → app/src/main/assets/ui_studio_visuals.json")

    return changes, notes


def main() -> int:
    parser = argparse.ArgumentParser(description="Применить макет WilyScout UI Studio к Android-ресурсам.")
    parser.add_argument(
        "layout_json",
        nargs="?",
        default="ui-studio/saved-layout.json",
        help="Путь к JSON-файлу макета (по умолчанию: ui-studio/saved-layout.json)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Только проверить и вывести изменения без записи файлов",
    )
    args = parser.parse_args()

    layout_path = Path(args.layout_json)
    if not layout_path.is_absolute():
        layout_path = ROOT / layout_path
    if not layout_path.exists():
        print(f"Файл макета не найден: {layout_path}", file=sys.stderr)
        return 1

    layout = json.loads(layout_path.read_text(encoding="utf-8"))
    if not isinstance(layout, dict) or not isinstance(layout.get("screens"), list):
        print("Некорректный формат saved-layout.json: ожидается объект с полем 'screens'", file=sys.stderr)
        return 1

    s_cnt, s_notes = apply_strings(layout, args.dry_run)
    m_cnt, m_notes = apply_activity_main(layout, args.dry_run)
    o_cnt, o_notes = apply_other_layouts(layout, args.dry_run)
    v_cnt, v_notes = apply_visuals(layout, args.dry_run)

    mode = "DRY-RUN" if args.dry_run else "APPLIED"
    print(f"[apply_ui_layout] {mode}: strings={s_cnt}, activity_main={m_cnt}, other_layouts={o_cnt}, visuals={v_cnt}")
    for line in s_notes + m_notes + o_notes + v_notes:
        print(f"  - {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
