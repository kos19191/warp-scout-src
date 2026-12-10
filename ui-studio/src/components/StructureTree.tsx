import React, { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Search,
  Plus,
  GripVertical,
  EyeOff,
  FolderPlus,
} from 'lucide-react';
import { isContainerNode } from '../model/treeOps';
import type { DropPosition, UIElement } from '../model/types';
import { AppIcon } from './Icons';

interface StructureTreeProps {
  screens: UIElement[];
  activeScreenId: string;
  selectedId: string | null;
  draggingId: string | null;
  onSelect: (id: string, screenId: string) => void;
  onDragStart: (id: string) => void;
  onDragEnd: () => void;
  onDrop: (targetId: string, pos: DropPosition) => void;
  onAddTab: () => void;
  onQuickAddChild: (parentId: string) => void;
}

const KIND_BADGE: Record<string, string> = {
  screen: 'экран',
  accordion: 'меню',
  card: 'карта',
  section: 'блок',
  row: 'ряд',
  orb: 'кнопка',
  routeMap: 'карта',
  button: 'кн.',
  switch: 'тумб.',
  checkbox: 'чек.',
  radio: 'выбор',
  toggleGroup: 'сегм.',
  spinner: 'список',
  input: 'поле',
  text: 'текст',
  metricCard: 'плитка',
  top3List: 'топ-3',
  appList: 'прил.',
  availList: 'дост.',
  proxyList: 'прокси',
  tonePicker: 'цвета',
  modeSwitch: 'режим',
  divider: 'линия',
};

function matchesQuery(node: UIElement, q: string): boolean {
  if (!q) return true;
  const low = q.toLowerCase();
  if (
    node.title.toLowerCase().includes(low) ||
    (node.subtitle && node.subtitle.toLowerCase().includes(low)) ||
    (node.androidId && node.androidId.toLowerCase().includes(low)) ||
    (node.stringKey && node.stringKey.toLowerCase().includes(low))
  ) {
    return true;
  }
  return Boolean(node.children?.some((ch) => matchesQuery(ch, q)));
}

export function StructureTree({
  screens,
  activeScreenId,
  selectedId,
  draggingId,
  onSelect,
  onDragStart,
  onDragEnd,
  onDrop,
  onAddTab,
  onQuickAddChild,
}: StructureTreeProps) {
  const [query, setQuery] = useState('');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [hoverDrop, setHoverDrop] = useState<{ id: string; pos: DropPosition } | null>(null);

  const toggleCollapse = (id: string) => {
    setCollapsed((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const filteredScreens = useMemo(
    () => (query.trim() ? screens.filter((s) => matchesQuery(s, query.trim())) : screens),
    [screens, query]
  );

  const renderTreeItem = (node: UIElement, screenId: string, depth: number) => {
    if (query.trim() && !matchesQuery(node, query.trim())) return null;

    const hasChildren = Boolean(node.children && node.children.length > 0);
    const isCollapsed = !query.trim() && (collapsed[node.id] ?? (depth >= 2 && node.kind === 'accordion'));
    const isSelected = selectedId === node.id;
    const isActiveScreen = node.kind === 'screen' && node.id === activeScreenId;
    const isDropHere = hoverDrop?.id === node.id;
    const dropPos = isDropHere ? hoverDrop?.pos : null;

    const handleDragOver = (e: React.DragEvent) => {
      if (!draggingId || draggingId === node.id) return;
      e.preventDefault();
      e.stopPropagation();
      const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
      const ratio = (e.clientY - rect.top) / Math.max(rect.height, 1);

      let pos: DropPosition;
      if (ratio < 0.28) pos = 'before';
      else if (ratio > 0.72) pos = 'after';
      else pos = 'inside'; // In tree view, dropping on center of ANY item nests into it!
      setHoverDrop({ id: node.id, pos });
    };

    const handleDrop = (e: React.DragEvent) => {
      if (!draggingId || draggingId === node.id) return;
      e.preventDefault();
      e.stopPropagation();
      const pos = hoverDrop?.id === node.id ? hoverDrop.pos : 'inside';
      setHoverDrop(null);
      onDrop(node.id, pos);
    };

    return (
      <div key={node.id} className="tree-branch">
        <div
          className={[
            'tree-row',
            isSelected ? 'is-selected' : '',
            isActiveScreen ? 'is-active-screen' : '',
            node.hidden ? 'is-hidden' : '',
            dropPos === 'before' ? 'drop-before' : '',
            dropPos === 'after' ? 'drop-after' : '',
            dropPos === 'inside' ? 'drop-inside' : '',
          ]
            .filter(Boolean)
            .join(' ')}
          style={{ paddingLeft: 8 + depth * 14 }}
          draggable
          onDragStart={(e) => {
            e.stopPropagation();
            e.dataTransfer.effectAllowed = 'move';
            e.dataTransfer.setData('text/plain', node.id);
            onDragStart(node.id);
          }}
          onDragOver={handleDragOver}
          onDragLeave={() => {
            if (hoverDrop?.id === node.id) setHoverDrop(null);
          }}
          onDragEnd={() => {
            setHoverDrop(null);
            onDragEnd();
          }}
          onDrop={handleDrop}
          onClick={() => onSelect(node.id, screenId)}
        >
          <span className="tree-drag">
            <GripVertical size={11} />
          </span>

          {hasChildren || isContainerNode(node) ? (
            <button
              type="button"
              className="tree-chev"
              onClick={(e) => {
                e.stopPropagation();
                toggleCollapse(node.id);
              }}
            >
              {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
            </button>
          ) : (
            <span className="tree-chev-spacer" />
          )}

          {node.kind === 'screen' && (
            <span className="tree-screen-icon">
              <AppIcon name={node.icon} size={13} />
            </span>
          )}

          <span className="tree-title" title={node.title}>
            {node.title}
          </span>

          {node.hidden && (
            <span className="tree-hidden-icon" title="Скрыт">
              <EyeOff size={11} />
            </span>
          )}

          <span className="tree-kind-tag">{KIND_BADGE[node.kind] || node.kind}</span>

          {isContainerNode(node) && (
            <button
              type="button"
              className="tree-add-mini"
              title="Добавить элемент внутрь"
              onClick={(e) => {
                e.stopPropagation();
                onQuickAddChild(node.id);
              }}
            >
              <Plus size={11} />
            </button>
          )}
        </div>

        {hasChildren && !isCollapsed && (
          <div className="tree-children">
            {node.children!.map((ch) => renderTreeItem(ch, screenId, depth + 1))}
          </div>
        )}
      </div>
    );
  };

  return (
    <aside className="studio-sidebar-left">
      <div className="panel-header">
        <div>
          <div className="panel-title">Структура приложения</div>
          <div className="panel-hint">Перетаскивайте пункты друг в друга или между вкладками</div>
        </div>
        <button type="button" className="icon-action-btn" title="Новая вкладка" onClick={onAddTab}>
          <FolderPlus size={15} />
        </button>
      </div>

      <div className="tree-search-wrap">
        <Search size={13} className="tree-search-icon" />
        <input
          type="text"
          className="tree-search-input"
          placeholder="Найти пункт, текст, R.id…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      <div className="tree-scroll">
        {filteredScreens.map((sc) => renderTreeItem(sc, sc.id, 0))}
      </div>

      <div className="tree-footer-tip">
        Совет: бросьте любой пункт в <strong>центр</strong> другого пункта в дереве, чтобы вложить его внутрь как подменю!
      </div>
    </aside>
  );
}
