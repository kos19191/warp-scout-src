import type { AppLayout, DiffChange, DropPosition, NodeKind, UIElement } from './types';

export const CONTAINER_KINDS: ReadonlySet<NodeKind> = new Set([
  'screen',
  'accordion',
  'card',
  'section',
  'row',
]);

export function isContainerNode(node: UIElement): boolean {
  return CONTAINER_KINDS.has(node.kind) || (Array.isArray(node.children) && node.children.length > 0);
}

export function cloneLayout(layout: AppLayout): AppLayout {
  return JSON.parse(JSON.stringify(layout)) as AppLayout;
}

export function genId(prefix = 'node'): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 8)}_${Date.now().toString(36).slice(-3)}`;
}

export function findNode(screens: UIElement[], id: string): UIElement | null {
  for (const s of screens) {
    if (s.id === id) return s;
    if (s.children) {
      const hit = findNode(s.children, id);
      if (hit) return hit;
    }
  }
  return null;
}

export function findNodePath(screens: UIElement[], id: string, trail: UIElement[] = []): UIElement[] | null {
  for (const s of screens) {
    const nextTrail = [...trail, s];
    if (s.id === id) return nextTrail;
    if (s.children) {
      const hit = findNodePath(s.children, id, nextTrail);
      if (hit) return hit;
    }
  }
  return null;
}

export function findParent(screens: UIElement[], id: string): { parent: UIElement | null; index: number } | null {
  for (let i = 0; i < screens.length; i++) {
    if (screens[i].id === id) {
      return { parent: null, index: i };
    }
    const ch = screens[i].children;
    if (ch) {
      for (let j = 0; j < ch.length; j++) {
        if (ch[j].id === id) return { parent: screens[i], index: j };
      }
      const deep = findParent(ch, id);
      if (deep) return deep;
    }
  }
  return null;
}

export function isDescendant(root: UIElement, targetId: string): boolean {
  if (!root.children) return false;
  for (const ch of root.children) {
    if (ch.id === targetId || isDescendant(ch, targetId)) return true;
  }
  return false;
}

export function updateNodeInLayout(
  layout: AppLayout,
  nodeId: string,
  updater: (node: UIElement) => UIElement
): AppLayout {
  const next = cloneLayout(layout);
  const visit = (list: UIElement[]): boolean => {
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === nodeId) {
        list[i] = updater(list[i]);
        return true;
      }
      if (list[i].children && visit(list[i].children!)) return true;
    }
    return false;
  };
  visit(next.screens);
  return next;
}

export function removeNodeFromList(list: UIElement[], nodeId: string): UIElement | null {
  for (let i = 0; i < list.length; i++) {
    if (list[i].id === nodeId) {
      return list.splice(i, 1)[0];
    }
    if (list[i].children) {
      const removed = removeNodeFromList(list[i].children!, nodeId);
      if (removed) return removed;
    }
  }
  return null;
}

export function deleteNodeInLayout(layout: AppLayout, nodeId: string): AppLayout {
  const next = cloneLayout(layout);
  // Don't delete the very last screen
  if (next.screens.length <= 1 && next.screens.some((s) => s.id === nodeId)) {
    return layout;
  }
  removeNodeFromList(next.screens, nodeId);
  return next;
}

function reassignIds(node: UIElement): UIElement {
  return {
    ...node,
    id: genId(node.kind),
    androidId: undefined,
    stringKey: undefined,
    subtitleKey: undefined,
    children: node.children ? node.children.map(reassignIds) : undefined,
  };
}

export function duplicateNodeInLayout(layout: AppLayout, nodeId: string): { layout: AppLayout; newId: string | null } {
  const next = cloneLayout(layout);
  let newId: string | null = null;
  const visit = (list: UIElement[]): boolean => {
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === nodeId) {
        const copy = reassignIds(JSON.parse(JSON.stringify(list[i])) as UIElement);
        copy.title = `${copy.title} (копия)`;
        list.splice(i + 1, 0, copy);
        newId = copy.id;
        return true;
      }
      if (list[i].children && visit(list[i].children!)) return true;
    }
    return false;
  };
  visit(next.screens);
  return { layout: next, newId };
}

export function insertNewNode(
  layout: AppLayout,
  targetId: string,
  position: DropPosition,
  newNode: UIElement
): AppLayout {
  const next = cloneLayout(layout);
  if (position === 'inside') {
    const target = findNode(next.screens, targetId);
    if (!target) return layout;
    if (!target.children) target.children = [];
    if (target.kind === 'accordion') target.expanded = true;
    target.children.push(newNode);
    return next;
  }

  const visit = (list: UIElement[]): boolean => {
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === targetId) {
        const idx = position === 'before' ? i : i + 1;
        list.splice(idx, 0, newNode);
        return true;
      }
      if (list[i].children && visit(list[i].children!)) return true;
    }
    return false;
  };
  visit(next.screens);
  return next;
}

/**
 * Move ANY element anywhere: reorder within same parent, move across screens/tabs,
 * or nest INSIDE any accordion/card/section — even inside another menu item!
 */
export function moveNodeInLayout(
  layout: AppLayout,
  sourceId: string,
  targetId: string,
  position: DropPosition
): AppLayout {
  if (sourceId === targetId) return layout;
  const next = cloneLayout(layout);

  const source = findNode(next.screens, sourceId);
  const target = findNode(next.screens, targetId);
  if (!source || !target) return layout;

  // Prevent dropping parent into its own descendant
  if (isDescendant(source, targetId)) return layout;

  // Screen-to-screen reordering
  if (source.kind === 'screen') {
    if (target.kind === 'screen' && position !== 'inside') {
      const removed = removeNodeFromList(next.screens, sourceId);
      if (!removed) return layout;
      const targetIdx = next.screens.findIndex((s) => s.id === targetId);
      if (targetIdx === -1) return layout;
      next.screens.splice(position === 'before' ? targetIdx : targetIdx + 1, 0, removed);
      return next;
    }
    // Convert screen into an accordion inside another screen if user drags a screen inside another screen!
    if (target.kind === 'screen' && position === 'inside') {
      const removed = removeNodeFromList(next.screens, sourceId);
      if (!removed) return layout;
      const asAccordion: UIElement = {
        ...removed,
        kind: 'accordion',
        screenRole: undefined,
        expanded: true,
        subtitle: removed.subtitle || 'Перенесённый раздел',
      };
      if (!target.children) target.children = [];
      target.children.push(asAccordion);
      return next;
    }
    return layout;
  }

  // Non-screen dropped onto screen -> always put inside screen!
  const effectivePos: DropPosition = target.kind === 'screen' ? 'inside' : position;

  const removed = removeNodeFromList(next.screens, sourceId);
  if (!removed) return layout;

  if (effectivePos === 'inside') {
    const freshTarget = findNode(next.screens, targetId);
    if (!freshTarget) return layout;
    if (!freshTarget.children) freshTarget.children = [];
    // If target was a leaf (e.g. button / metricCard / text) and now gets children,
    // keep its visual identity or promote to accordion if needed — actually keeping its kind
    // or converting to accordion makes nested submenus super clear!
    if (!CONTAINER_KINDS.has(freshTarget.kind)) {
      freshTarget.kind = 'accordion';
      freshTarget.expanded = true;
    } else if (freshTarget.kind === 'accordion') {
      freshTarget.expanded = true;
    }
    freshTarget.children.push(removed);
    return next;
  }

  const insertRelative = (list: UIElement[]): boolean => {
    for (let i = 0; i < list.length; i++) {
      if (list[i].id === targetId) {
        const idx = effectivePos === 'before' ? i : i + 1;
        list.splice(idx, 0, removed);
        return true;
      }
      if (list[i].children && insertRelative(list[i].children!)) return true;
    }
    return false;
  };
  insertRelative(next.screens);
  return next;
}

export function nudgeNode(layout: AppLayout, nodeId: string, dir: -1 | 1): AppLayout {
  const next = cloneLayout(layout);
  const parentInfo = findParent(next.screens, nodeId);
  if (!parentInfo) return layout;
  const list = parentInfo.parent ? parentInfo.parent.children! : next.screens;
  const idx = parentInfo.index;
  const targetIdx = idx + dir;
  if (targetIdx < 0 || targetIdx >= list.length) return layout;
  const [item] = list.splice(idx, 1);
  list.splice(targetIdx, 0, item);
  return next;
}

export function promoteNodeOut(layout: AppLayout, nodeId: string): AppLayout {
  const path = findNodePath(layout.screens, nodeId);
  if (!path || path.length < 3) return layout; // Already direct child of screen
  const parent = path[path.length - 2];
  return moveNodeInLayout(layout, nodeId, parent.id, 'after');
}

export function listAllContainers(screens: UIElement[]): { id: string; label: string; depth: number; kind: NodeKind }[] {
  const out: { id: string; label: string; depth: number; kind: NodeKind }[] = [];
  const walk = (nodes: UIElement[], depth: number) => {
    for (const n of nodes) {
      if (isContainerNode(n)) {
        out.push({ id: n.id, label: n.title, depth, kind: n.kind });
      }
      if (n.children) walk(n.children, depth + 1);
    }
  };
  walk(screens, 0);
  return out;
}

interface FlatMeta {
  node: UIElement;
  parentId: string | null;
  parentTitle: string;
  screenId: string;
  screenTitle: string;
  index: number;
}

function flattenLayout(screens: UIElement[]): Map<string, FlatMeta> {
  const map = new Map<string, FlatMeta>();
  for (let si = 0; si < screens.length; si++) {
    const sc = screens[si];
    map.set(sc.id, {
      node: sc,
      parentId: null,
      parentTitle: 'Корень',
      screenId: sc.id,
      screenTitle: sc.title,
      index: si,
    });
    const walk = (list: UIElement[], parentId: string, parentTitle: string) => {
      for (let i = 0; i < list.length; i++) {
        const n = list[i];
        map.set(n.id, {
          node: n,
          parentId,
          parentTitle,
          screenId: sc.id,
          screenTitle: sc.title,
          index: i,
        });
        if (n.children) walk(n.children, n.id, n.title);
      }
    };
    if (sc.children) walk(sc.children, sc.id, sc.title);
  }
  return map;
}

export function computeDiff(original: AppLayout, current: AppLayout): DiffChange[] {
  const origMap = flattenLayout(original.screens);
  const currMap = flattenLayout(current.screens);
  const changes: DiffChange[] = [];

  if (original.brandTitle !== current.brandTitle) {
    changes.push({
      type: 'renamed',
      nodeId: 'brand',
      title: current.brandTitle,
      stringKey: 'simple_brand',
      detail: `Название бренда: «${original.brandTitle}» → «${current.brandTitle}»`,
    });
  }
  if (original.statusBarTitle !== current.statusBarTitle) {
    changes.push({
      type: 'renamed',
      nodeId: 'statusBar',
      title: current.statusBarTitle,
      stringKey: 'conn_off',
      detail: `Статус выкл.: «${original.statusBarTitle}» → «${current.statusBarTitle}»`,
    });
  }

  // Animations & Media visual changes
  const oa = original.animations;
  const ca = current.animations;
  if (oa && ca) {
    if (oa.connecting !== ca.connecting) {
      changes.push({ type: 'visual', nodeId: 'anim_connecting', title: 'Анимация подключения', detail: `${oa.connecting} → ${ca.connecting}` });
    }
    if (oa.scanning !== ca.scanning) {
      changes.push({ type: 'visual', nodeId: 'anim_scanning', title: 'Анимация подбора', detail: `${oa.scanning} → ${ca.scanning}` });
    }
    if (oa.flash !== ca.flash) {
      changes.push({ type: 'visual', nodeId: 'anim_flash', title: 'Вспышка подключения', detail: `${oa.flash} → ${ca.flash}` });
    }
    if (oa.connectedIdle !== ca.connectedIdle) {
      changes.push({ type: 'visual', nodeId: 'anim_idle', title: 'Фон «Подключено»', detail: `${oa.connectedIdle} → ${ca.connectedIdle}` });
    }
    if (oa.routeMap !== ca.routeMap) {
      changes.push({ type: 'visual', nodeId: 'anim_route', title: 'Анимация карты маршрута', detail: `${oa.routeMap} → ${ca.routeMap}` });
    }
    if (oa.speed !== ca.speed) {
      changes.push({ type: 'visual', nodeId: 'anim_speed', title: 'Скорость анимаций', detail: `${oa.speed}× → ${ca.speed}×` });
    }
    if (oa.glowIntensity !== ca.glowIntensity) {
      changes.push({ type: 'visual', nodeId: 'anim_glow', title: 'Яркость свечения', detail: `${Math.round(oa.glowIntensity * 100)}% → ${Math.round(ca.glowIntensity * 100)}%` });
    }
    if ((oa.accentOverride || '') !== (ca.accentOverride || '') || (oa.partnerOverride || '') !== (ca.partnerOverride || '')) {
      changes.push({
        type: 'visual',
        nodeId: 'anim_colors',
        title: 'Свои цвета анимации',
        detail: `Основной: ${ca.accentOverride || 'по теме'}, второй: ${ca.partnerOverride || 'по теме'}`,
      });
    }
  }
  const om = original.media;
  const cm = current.media;
  if (om && cm) {
    if (Boolean(cm.logoImage) && cm.logoImage !== om.logoImage) {
      changes.push({ type: 'visual', nodeId: 'media_logo', title: 'Логотип приложения (ic_fox_logo.png)', detail: 'Загружена своя картинка' });
    }
    if (Boolean(cm.shieldImage) && cm.shieldImage !== om.shieldImage) {
      changes.push({ type: 'visual', nodeId: 'media_shield', title: 'Щит / эмблема (ic_fox_shield.png)', detail: 'Загружена своя картинка' });
    }
    if (cm.orbCenterMode !== om.orbCenterMode || Boolean(cm.orbCenterImage)) {
      changes.push({ type: 'visual', nodeId: 'media_orb_center', title: 'Картинка в центре кнопки', detail: `Режим: ${cm.orbCenterMode}` });
    }
    if (Boolean(cm.backgroundImage)) {
      changes.push({
        type: 'visual',
        nodeId: 'media_bg',
        title: 'Фоновое изображение экрана',
        detail: `Загружено (прозрачность ${Math.round(cm.backgroundOpacity * 100)}%, размытие ${cm.backgroundBlur}px)`,
      });
    }
  }

  // Check tab order
  const origTabs = original.screens.filter((s) => s.screenRole === 'tab').map((s) => s.id);
  const currTabs = current.screens.filter((s) => s.screenRole === 'tab').map((s) => s.id);
  if (origTabs.join(',') !== currTabs.join(',')) {
    const currNames = current.screens.filter((s) => s.screenRole === 'tab').map((s) => s.title);
    changes.push({
      type: 'reordered_tabs',
      nodeId: 'navBar',
      title: 'Нижняя панель вкладок',
      androidId: 'navBar',
      detail: `Новый порядок вкладок: ${currNames.join(' → ')}`,
    });
  }

  for (const [id, curr] of currMap.entries()) {
    const orig = origMap.get(id);
    if (!orig) {
      changes.push({
        type: 'added',
        nodeId: id,
        title: curr.node.title,
        detail: `Добавлен элемент (${curr.node.kind}) в «${curr.screenTitle}» → «${curr.parentTitle}»`,
      });
      continue;
    }

    if (orig.parentId !== curr.parentId) {
      changes.push({
        type: 'moved',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        detail: `Перенесён: из «${orig.screenTitle} / ${orig.parentTitle}» → в «${curr.screenTitle} / ${curr.parentTitle}» (поз. ${curr.index + 1})`,
      });
    } else if (orig.index !== curr.index && curr.node.kind !== 'screen') {
      changes.push({
        type: 'moved',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        detail: `Переставлен внутри «${curr.parentTitle}»: поз. ${orig.index + 1} → ${curr.index + 1}`,
      });
    }

    if (orig.node.title !== curr.node.title) {
      changes.push({
        type: 'renamed',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        stringKey: curr.node.stringKey,
        detail: `Текст изменён: «${orig.node.title}» → «${curr.node.title}»`,
      });
    }

    if ((orig.node.subtitle || '') !== (curr.node.subtitle || '')) {
      changes.push({
        type: 'edited',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        stringKey: curr.node.subtitleKey,
        detail: `Подпись изменена: «${orig.node.subtitle || '—'}» → «${curr.node.subtitle || '—'}»`,
      });
    }

    if (orig.node.kind !== curr.node.kind) {
      changes.push({
        type: 'edited',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        detail: `Тип изменён: ${orig.node.kind} → ${curr.node.kind}`,
      });
    }

    if (orig.node.icon !== curr.node.icon || Boolean(curr.node.customIcon) !== Boolean(orig.node.customIcon)) {
      changes.push({
        type: 'visual',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        detail: curr.node.customIcon
          ? 'Загружена своя иконка-картинка'
          : `Иконка изменена: ${orig.node.icon || 'нет'} → ${curr.node.icon || 'нет'}`,
      });
    }

    if (Boolean(orig.node.hidden) !== Boolean(curr.node.hidden)) {
      changes.push({
        type: 'hidden',
        nodeId: id,
        title: curr.node.title,
        androidId: curr.node.androidId,
        detail: curr.node.hidden ? 'Скрыт в интерфейсе' : 'Снова показан',
      });
    }
  }

  for (const [id, orig] of origMap.entries()) {
    if (!currMap.has(id)) {
      changes.push({
        type: 'removed',
        nodeId: id,
        title: orig.node.title,
        androidId: orig.node.androidId,
        detail: `Удалён из «${orig.screenTitle} / ${orig.parentTitle}»`,
      });
    }
  }

  return changes;
}

export function generateMigrationMarkdown(original: AppLayout, current: AppLayout): string {
  const changes = computeDiff(original, current);
  const lines: string[] = [
    `# План переноса макета в WilyScout (${current.version})`,
    '',
    `- Исходная версия: \`${current.version}\` (коммит \`${current.sourceCommit}\`)`,
    `- Всего изменений относительно оригинала: **${changes.length}**`,
    '',
  ];

  if (changes.length === 0) {
    lines.push('Изменений пока нет — структура совпадает с оригиналом `1.10.51-beta3-27`.');
  } else {
    const groups: { key: DiffChange['type'][]; heading: string }[] = [
      { key: ['visual'], heading: '## 1. Анимации, цвета и картинки' },
      { key: ['reordered_tabs'], heading: '## 2. Порядок вкладок (`navBar`)' },
      { key: ['moved'], heading: '## 3. Перемещения и вложенность меню' },
      { key: ['renamed', 'edited'], heading: '## 4. Изменения текстов и подписей (`strings.xml`)' },
      { key: ['added'], heading: '## 5. Новые элементы и разделы' },
      { key: ['hidden', 'removed'], heading: '## 6. Скрытые / удалённые элементы' },
    ];

    for (const g of groups) {
      const items = changes.filter((c) => g.key.includes(c.type));
      if (items.length === 0) continue;
      lines.push(g.heading, '');
      for (const item of items) {
        const meta: string[] = [];
        if (item.androidId) meta.push(`id: \`@+id/${item.androidId}\``);
        if (item.stringKey) meta.push(`string: \`@string/${item.stringKey}\``);
        const suffix = meta.length ? ` (${meta.join(', ')})` : '';
        lines.push(`- **${item.title}**${suffix} — ${item.detail}`);
      }
      lines.push('');
    }
  }

  lines.push('## Итоговое дерево экранов и меню', '');
  const dumpTree = (nodes: UIElement[], indent: string) => {
    for (const n of nodes) {
      const tag = n.hidden ? ' *(скрыт)*' : '';
      const aid = n.androidId ? ` \`#${n.androidId}\`` : '';
      lines.push(`${indent}- [${n.kind}] **${n.title}**${aid}${tag}`);
      if (n.children && n.children.length > 0) {
        dumpTree(n.children, indent + '  ');
      }
    }
  };
  dumpTree(current.screens, '');
  lines.push('');

  return lines.join('\n');
}
