import React, { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  GripVertical,
  ArrowUp,
  ArrowDown,
  Plus,
  Trash2,
  EyeOff,
  Check,
  X,
} from 'lucide-react';
import type { PhoneThemeVars } from '../model/themes';
import { GLASS_TONES, SOFT_TONES } from '../model/themes';
import { isContainerNode } from '../model/treeOps';
import type {
  AnimationConfig,
  DesignKind,
  DropPosition,
  MediaConfig,
  ThemeMode,
  TunnelSimState,
  UIElement,
} from '../model/types';
import { AppIcon } from './Icons';
import { PowerOrb } from './PowerOrb';
import { RouteMap } from './RouteMap';

export interface NodeInteractionCtx {
  theme: PhoneThemeVars;
  design: DesignKind;
  themeMode: ThemeMode;
  softTone: number;
  glassTone: number;
  animations: AnimationConfig;
  media: MediaConfig;
  flashNonce: number;
  simState: TunnelSimState;
  editMode: boolean;
  selectedId: string | null;
  draggingId: string | null;
  dropTarget: { id: string; pos: DropPosition } | null;
  onSelect: (id: string) => void;
  onUpdateNode: (id: string, patch: Partial<UIElement>) => void;
  onDeleteNode: (id: string) => void;
  onNudgeNode: (id: string, dir: -1 | 1) => void;
  onQuickAddChild: (parentId: string) => void;
  onDragStart: (id: string) => void;
  onDragOver: (id: string, pos: DropPosition) => void;
  onDragEnd: () => void;
  onDrop: (targetId: string, pos: DropPosition) => void;
  onToggleSim: () => void;
  onNavigateScreen: (screenId: string) => void;
  onChangeDesign: (d: DesignKind) => void;
  onChangeThemeMode: (m: ThemeMode) => void;
  onChangeTone: (idx: number) => void;
}

function InlineEditableText({
  value,
  editMode,
  onSave,
  className,
  style,
  multiline = false,
}: {
  value: string;
  editMode: boolean;
  onSave: (val: string) => void;
  className?: string;
  style?: React.CSSProperties;
  multiline?: boolean;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value);

  if (!editMode) {
    return (
      <span className={className} style={style}>
        {value}
      </span>
    );
  }

  if (editing) {
    const commit = () => {
      setEditing(false);
      const trimmed = draft.trim();
      if (trimmed && trimmed !== value) {
        onSave(trimmed);
      } else {
        setDraft(value);
      }
    };
    const commonProps = {
      value: draft,
      autoFocus: true,
      onClick: (e: React.MouseEvent) => e.stopPropagation(),
      onMouseDown: (e: React.MouseEvent) => e.stopPropagation(),
      onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setDraft(e.target.value),
      onBlur: commit,
      onKeyDown: (e: React.KeyboardEvent) => {
        if (e.key === 'Escape') {
          setDraft(value);
          setEditing(false);
        } else if (e.key === 'Enter' && (!multiline || e.ctrlKey || e.metaKey)) {
          e.preventDefault();
          commit();
        }
      },
      className: 'ws-inline-input',
      style: { ...style, width: '100%' },
    };
    return multiline ? <textarea rows={3} {...commonProps} /> : <input type="text" {...commonProps} />;
  }

  return (
    <span
      className={`${className || ''} ws-editable-text`}
      style={style}
      title="Двойной клик (или клик по выделенному) — редактировать текст"
      onDoubleClick={(e) => {
        e.stopPropagation();
        setDraft(value);
        setEditing(true);
      }}
    >
      {value}
    </span>
  );
}

const SAMPLE_APPS = [
  { name: 'Telegram', pkg: 'org.telegram.messenger', exit: 'Само' },
  { name: 'YouTube', pkg: 'com.google.android.youtube', exit: 'WARP' },
  { name: 'Chrome', pkg: 'com.android.chrome', exit: 'По сайтам' },
  { name: 'Discord', pkg: 'com.discord', exit: 'WARP' },
  { name: 'ChatGPT', pkg: 'com.openai.chatgpt', exit: '2-й выход' },
];

const SAMPLE_AVAIL = [
  { name: 'YouTube', ok: true, note: 'открылся · 118 мс' },
  { name: 'Discord', ok: true, note: 'открылся · 94 мс' },
  { name: 'Instagram / X', ok: true, note: 'открылся · 142 мс' },
  { name: 'Telegram', ok: true, note: 'подключился · 61 мс' },
  { name: 'ChatGPT', ok: true, note: 'выход DE · доступен' },
];

const SAMPLE_PROXIES = [
  { host: 'mtproto-nl-01.proxy.net:443', ms: '48 мс' },
  { host: 'tg-fast-de.relay.io:8443', ms: '62 мс' },
  { host: 'fi-edge-09.mt.org:443', ms: '79 мс' },
];

export function PhoneNodeRenderer({
  node,
  ctx,
  depth = 0,
}: {
  node: UIElement;
  ctx: NodeInteractionCtx;
  depth?: number;
}) {
  const { theme, editMode, selectedId, draggingId, dropTarget } = ctx;
  const [appExits, setAppExits] = useState<Record<string, string>>({});

  if (node.hidden && !editMode) return null;

  const isSelected = editMode && selectedId === node.id;
  const isDragging = draggingId === node.id;
  const isDropHere = dropTarget?.id === node.id;
  const dropPos = isDropHere ? dropTarget?.pos : null;
  const canAcceptInside = isContainerNode(node);

  const handleDragStart = (e: React.DragEvent) => {
    if (!editMode) return;
    e.stopPropagation();
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', node.id);
    ctx.onDragStart(node.id);
  };

  const handleDragOver = (e: React.DragEvent) => {
    if (!editMode || !draggingId || draggingId === node.id) return;
    e.preventDefault();
    e.stopPropagation();
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const ratio = (e.clientY - rect.top) / Math.max(rect.height, 1);

    let pos: DropPosition;
    if (canAcceptInside || e.shiftKey) {
      if (ratio < 0.25) pos = 'before';
      else if (ratio > 0.75) pos = 'after';
      else pos = 'inside';
    } else {
      pos = ratio < 0.5 ? 'before' : 'after';
    }
    ctx.onDragOver(node.id, pos);
  };

  const handleDrop = (e: React.DragEvent) => {
    if (!editMode || !draggingId || draggingId === node.id) return;
    e.preventDefault();
    e.stopPropagation();
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const ratio = (e.clientY - rect.top) / Math.max(rect.height, 1);
    let pos: DropPosition;
    if (canAcceptInside || e.shiftKey) {
      if (ratio < 0.25) pos = 'before';
      else if (ratio > 0.75) pos = 'after';
      else pos = 'inside';
    } else {
      pos = ratio < 0.5 ? 'before' : 'after';
    }
    ctx.onDrop(node.id, pos);
  };

  const renderChildren = (list?: UIElement[]) => {
    if (!list || list.length === 0) {
      if (!editMode) return null;
      return (
        <div
          className="ws-empty-drop"
          style={{ borderColor: `${theme.outline}55`, color: theme.onSurfaceVariant }}
        >
          Перетащите элемент сюда или нажмите +
        </div>
      );
    }
    return list.map((ch) => (
      <PhoneNodeRenderer key={ch.id} node={ch} ctx={ctx} depth={depth + 1} />
    ));
  };

  const renderBody = () => {
    switch (node.kind) {
      case 'orb':
        return (
          <div style={{ textAlign: 'center' }}>
            <PowerOrb
              compact={node.androidId === 'advOrb'}
              design={ctx.design}
              themeMode={ctx.themeMode}
              theme={theme}
              animations={ctx.animations}
              media={ctx.media}
              flashNonce={ctx.flashNonce}
              simState={ctx.simState}
              labelOff={node.title}
              onToggleSim={ctx.onToggleSim}
              editMode={editMode}
            />
            {node.subtitle && (
              <div className="ws-orb-sub" style={{ color: theme.onSurfaceVariant }}>
                <InlineEditableText
                  value={node.subtitle}
                  editMode={editMode}
                  onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                />
              </div>
            )}
          </div>
        );

      case 'routeMap':
        return <RouteMap theme={theme} animations={ctx.animations} simState={ctx.simState} />;

      case 'row':
        return (
          <div className="ws-row-grid">
            {node.children && node.children.length > 0 ? (
              node.children.map((ch) => (
                <PhoneNodeRenderer key={ch.id} node={ch} ctx={ctx} depth={depth + 1} />
              ))
            ) : (
              <div className="ws-empty-drop" style={{ color: theme.onSurfaceVariant }}>
                Пустая строка (перетащите карточки сюда)
              </div>
            )}
          </div>
        );

      case 'card':
        return (
          <div
            className="ws-card"
            style={{
              background: theme.card,
              borderColor: theme.cardBorder,
              backdropFilter: theme.isGlass ? 'blur(14px)' : undefined,
            }}
            onClick={(e) => {
              if (!editMode && node.androidId === 'simpleRouteCard') {
                e.stopPropagation();
                ctx.onNavigateScreen('screen_route');
              }
            }}
          >
            <div className="ws-card-head">
              {(node.icon || node.customIcon) && (
                <span className="ws-icon-badge" style={{ color: theme.accent }}>
                  <AppIcon name={node.icon} customIcon={node.customIcon} size={17} color={theme.accent} />
                </span>
              )}
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="ws-card-title" style={{ color: theme.onSurface }}>
                  <InlineEditableText
                    value={node.title}
                    editMode={editMode}
                    onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
                  />
                </div>
                {node.subtitle && (
                  <div className="ws-card-sub" style={{ color: theme.onSurfaceVariant }}>
                    <InlineEditableText
                      value={node.subtitle}
                      editMode={editMode}
                      multiline
                      onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                    />
                  </div>
                )}
              </div>
              {node.badge && (
                <span className="ws-pill" style={{ background: theme.accentSoft, color: theme.accent }}>
                  {node.badge}
                </span>
              )}
            </div>
            {(node.children && node.children.length > 0) || (editMode && node.androidId !== 'simpleRouteCard') ? (
              <div className="ws-card-body">{renderChildren(node.children)}</div>
            ) : null}
          </div>
        );

      case 'metricCard':
        return (
          <div
            className="ws-metric-card"
            style={{
              background: theme.card,
              borderColor: theme.cardBorder,
            }}
            onClick={(e) => {
              if (!editMode && node.androidId === 'simpleCardTunnel') {
                e.stopPropagation();
                ctx.onNavigateScreen('tab_apps');
              }
            }}
          >
            <div className="ws-metric-head">
              {(node.icon || node.customIcon) && (
                <AppIcon name={node.icon} customIcon={node.customIcon} size={14} color={theme.accent} />
              )}
              <span className="ws-metric-label" style={{ color: theme.onSurfaceVariant }}>
                <InlineEditableText
                  value={node.title}
                  editMode={editMode}
                  onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
                />
              </span>
            </div>
            <div className="ws-metric-val" style={{ color: theme.onSurface }}>
              <InlineEditableText
                value={node.value || '—'}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { value: v })}
              />
            </div>
            {node.subtitle && (
              <div className="ws-metric-sub" style={{ color: theme.onSurfaceVariant }}>
                <InlineEditableText
                  value={node.subtitle}
                  editMode={editMode}
                  onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                />
              </div>
            )}
            {node.badge && (
              <div className="ws-metric-action" style={{ color: theme.accent }}>
                {node.badge}
              </div>
            )}
          </div>
        );

      case 'accordion': {
        const isOpen = node.expanded ?? false;
        return (
          <div
            className="ws-accordion"
            style={{
              background: theme.card,
              borderColor: theme.cardBorder,
            }}
          >
            <div
              className="ws-accordion-head"
              onClick={(e) => {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { expanded: !isOpen });
                if (editMode) ctx.onSelect(node.id);
              }}
            >
              {(node.icon || node.customIcon) && (
                <span className="ws-icon-badge" style={{ background: theme.accentSoft }}>
                  <AppIcon name={node.icon} customIcon={node.customIcon} size={16} color={theme.accent} />
                </span>
              )}
              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="ws-accordion-title" style={{ color: theme.onSurface }}>
                  <InlineEditableText
                    value={node.title}
                    editMode={editMode}
                    onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
                  />
                  {node.children && (
                    <span className="ws-count-chip" style={{ color: theme.onSurfaceVariant }}>
                      {node.children.length}
                    </span>
                  )}
                </div>
                {node.subtitle && (
                  <div className="ws-accordion-sub" style={{ color: theme.onSurfaceVariant }}>
                    <InlineEditableText
                      value={node.subtitle}
                      editMode={editMode}
                      multiline
                      onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                    />
                  </div>
                )}
              </div>
              <span style={{ color: theme.onSurfaceVariant, display: 'flex' }}>
                {isOpen ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
              </span>
            </div>
            {isOpen && (
              <div
                className="ws-accordion-body"
                style={{ borderTopColor: `${theme.outline}26` }}
              >
                {renderChildren(node.children)}
              </div>
            )}
          </div>
        );
      }

      case 'section':
        return (
          <div className="ws-section">
            <div className="ws-section-header" style={{ color: theme.accent }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </div>
            {node.subtitle && (
              <div className="ws-caption" style={{ color: theme.onSurfaceVariant, marginBottom: 6 }}>
                <InlineEditableText
                  value={node.subtitle}
                  editMode={editMode}
                  multiline
                  onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                />
              </div>
            )}
            <div className="ws-section-body">{renderChildren(node.children)}</div>
          </div>
        );

      case 'button': {
        const v = node.variant || 'filled';
        let bg = theme.accent;
        let color = theme.onAccent;
        let border = 'transparent';
        if (v === 'tonal') {
          bg = theme.tonalBg;
          color = theme.tonalText;
        } else if (v === 'outlined') {
          bg = 'transparent';
          color = theme.accent;
          border = `${theme.accent}77`;
        } else if (v === 'text') {
          bg = 'transparent';
          color = theme.accent;
        } else if (v === 'danger') {
          bg = 'transparent';
          color = theme.error;
          border = `${theme.error}77`;
        }
        return (
          <button
            type="button"
            className="ws-btn"
            style={{ background: bg, color, borderColor: border }}
            onClick={(e) => {
              if (!editMode) {
                e.stopPropagation();
                if (node.androidId === 'btnTunnel' || node.androidId === 'btnRun' || node.androidId === 'routeScan') {
                  ctx.onToggleSim();
                }
              }
            }}
          >
            {(node.icon || node.customIcon) && (
              <AppIcon name={node.icon} customIcon={node.customIcon} size={15} color={color} />
            )}
            <InlineEditableText
              value={node.title}
              editMode={editMode}
              onSave={(val) => ctx.onUpdateNode(node.id, { title: val })}
            />
          </button>
        );
      }

      case 'switch':
        return (
          <div
            className="ws-switch-row"
            onClick={(e) => {
              if (!editMode) {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }
            }}
          >
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="ws-row-label" style={{ color: theme.onSurface }}>
                <InlineEditableText
                  value={node.title}
                  editMode={editMode}
                  onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
                />
              </div>
              {node.subtitle && (
                <div className="ws-caption" style={{ color: theme.onSurfaceVariant }}>
                  <InlineEditableText
                    value={node.subtitle}
                    editMode={editMode}
                    multiline
                    onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                  />
                </div>
              )}
            </div>
            <button
              type="button"
              className={`ws-switch-track ${node.checked ? 'is-checked' : ''}`}
              style={{
                background: node.checked ? theme.accent : `${theme.outline}44`,
              }}
              onClick={(e) => {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }}
            >
              <span className="ws-switch-thumb" />
            </button>
          </div>
        );

      case 'checkbox':
        return (
          <div
            className="ws-check-row"
            onClick={(e) => {
              if (!editMode) {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }
            }}
          >
            <button
              type="button"
              className="ws-checkbox-box"
              style={{
                background: node.checked ? theme.accent : 'transparent',
                borderColor: node.checked ? theme.accent : theme.outline,
                color: theme.onAccent,
              }}
              onClick={(e) => {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }}
            >
              {node.checked && <Check size={12} strokeWidth={3} />}
            </button>
            <span className="ws-row-label" style={{ color: theme.onSurface }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </span>
          </div>
        );

      case 'radio':
        return (
          <div
            className="ws-check-row"
            onClick={(e) => {
              if (!editMode) {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }
            }}
          >
            <button
              type="button"
              className="ws-radio-dot"
              style={{
                borderColor: node.checked ? theme.accent : theme.outline,
              }}
              onClick={(e) => {
                e.stopPropagation();
                ctx.onUpdateNode(node.id, { checked: !node.checked });
              }}
            >
              {node.checked && <span style={{ background: theme.accent }} />}
            </button>
            <span className="ws-row-label" style={{ color: theme.onSurface }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </span>
          </div>
        );

      case 'toggleGroup': {
        const opts = node.options || ['Вариант 1', 'Вариант 2'];
        const sel = node.selectedOption ?? 0;
        return (
          <div className="ws-field-block">
            {node.title && (
              <div className="ws-field-label" style={{ color: theme.onSurfaceVariant }}>
                <InlineEditableText
                  value={node.title}
                  editMode={editMode}
                  onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
                />
              </div>
            )}
            <div className="ws-toggle-group" style={{ borderColor: `${theme.outline}66` }}>
              {opts.map((opt, idx) => {
                const active = idx === sel;
                return (
                  <button
                    key={idx}
                    type="button"
                    className="ws-toggle-seg"
                    style={{
                      background: active ? theme.tonalBg : 'transparent',
                      color: active ? theme.tonalText : theme.onSurfaceVariant,
                      borderRightColor: `${theme.outline}44`,
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      ctx.onUpdateNode(node.id, { selectedOption: idx });
                      if (node.androidId === 'themeGroup') {
                        if (idx === 1) ctx.onChangeThemeMode('light');
                        if (idx === 2 || idx === 0) ctx.onChangeThemeMode('dark');
                      }
                    }}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>
          </div>
        );
      }

      case 'spinner': {
        const opts = node.options || ['По умолчанию'];
        const sel = node.selectedOption ?? 0;
        return (
          <div className="ws-field-block">
            <div className="ws-field-label" style={{ color: theme.onSurfaceVariant }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </div>
            <select
              className="ws-select"
              value={sel}
              style={{
                background: theme.card,
                color: theme.onSurface,
                borderColor: `${theme.outline}66`,
              }}
              onClick={(e) => e.stopPropagation()}
              onChange={(e) => {
                const idx = Number(e.target.value);
                ctx.onUpdateNode(node.id, { selectedOption: idx });
                if (node.androidId === 'designSpinner') {
                  const kinds: DesignKind[] = ['premium', 'soft', 'glass', 'classic'];
                  ctx.onChangeDesign(kinds[idx] || 'premium');
                }
              }}
            >
              {opts.map((o, i) => (
                <option key={i} value={i}>
                  {o}
                </option>
              ))}
            </select>
          </div>
        );
      }

      case 'input':
        return (
          <div className="ws-field-block">
            <div className="ws-field-label" style={{ color: theme.onSurfaceVariant }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </div>
            <div
              className="ws-input-box"
              style={{
                borderColor: `${theme.outline}66`,
                color: node.value ? theme.onSurface : theme.onSurfaceVariant,
                background: `${theme.surface}88`,
              }}
            >
              {node.value || node.subtitle || 'Введите значение…'}
            </div>
            {node.subtitle && (
              <div className="ws-caption" style={{ color: theme.onSurfaceVariant }}>
                <InlineEditableText
                  value={node.subtitle}
                  editMode={editMode}
                  multiline
                  onSave={(v) => ctx.onUpdateNode(node.id, { subtitle: v })}
                />
              </div>
            )}
          </div>
        );

      case 'text': {
        const v = node.variant;
        return (
          <div className="ws-text-row">
            <div style={{ flex: 1, minWidth: 0 }}>
              <div
                className={
                  v === 'header'
                    ? 'ws-section-header'
                    : v === 'caption'
                    ? 'ws-caption'
                    : v === 'mono'
                    ? 'ws-mono-box'
                    : 'ws-body-text'
                }
                style={{
                  color:
                    v === 'header'
                      ? theme.accent
                      : v === 'caption'
                      ? theme.onSurfaceVariant
                      : theme.onSurface,
                  background: v === 'mono' ? `${theme.bg0}cc` : undefined,
                  borderColor: v === 'mono' ? `${theme.outline}44` : undefined,
                }}
              >
                <InlineEditableText
                  value={node.title}
                  editMode={editMode}
                  multiline
                  onSave={(val) => ctx.onUpdateNode(node.id, { title: val })}
                />
              </div>
              {node.subtitle && (
                <div className="ws-caption" style={{ color: theme.onSurfaceVariant, marginTop: 2 }}>
                  <InlineEditableText
                    value={node.subtitle}
                    editMode={editMode}
                    multiline
                    onSave={(val) => ctx.onUpdateNode(node.id, { subtitle: val })}
                  />
                </div>
              )}
            </div>
            {node.badge && (
              <span className="ws-pill" style={{ background: theme.accentSoft, color: theme.accent }}>
                {node.badge}
              </span>
            )}
          </div>
        );
      }

      case 'top3List':
        return (
          <div className="ws-mini-list">
            {[
              { ep: '162.159.192.1:2408', ms: '42 мс · DE', backup: false, active: true },
              { ep: '188.114.96.4:500', ms: '51 мс · NL', backup: true, active: false },
              { ep: '162.159.195.7:854', ms: '64 мс · DE', backup: false, active: false },
            ].map((item) => (
              <div
                key={item.ep}
                className="ws-mini-row"
                style={{ borderColor: `${theme.outline}2a` }}
              >
                <span
                  className="ws-dot-ring"
                  style={{
                    borderColor: item.backup ? theme.accent : theme.outline,
                    background: item.backup ? theme.accent : 'transparent',
                  }}
                />
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: theme.onSurface }}>{item.ep}</div>
                  <div style={{ fontSize: 10.5, color: theme.onSurfaceVariant }}>{item.ms}</div>
                </div>
                <span
                  className="ws-pill"
                  style={{
                    background: item.active ? `${theme.ok}22` : theme.accentSoft,
                    color: item.active ? theme.ok : theme.accent,
                  }}
                >
                  {item.active ? 'Сейчас' : 'Перейти'}
                </span>
              </div>
            ))}
          </div>
        );

      case 'appList':
        return (
          <div className="ws-mini-list">
            {SAMPLE_APPS.map((a) => {
              const cur = appExits[a.pkg] || a.exit;
              const cycle = () => {
                const modes = ['Само', 'WARP', '2-й выход', 'Напрямую'];
                const next = modes[(modes.indexOf(cur) + 1) % modes.length];
                setAppExits((prev) => ({ ...prev, [a.pkg]: next }));
              };
              return (
                <div key={a.pkg} className="ws-mini-row" style={{ borderColor: `${theme.outline}26` }}>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 12.5, fontWeight: 500, color: theme.onSurface }}>{a.name}</div>
                    <div style={{ fontSize: 10, color: theme.onSurfaceVariant }}>{a.pkg}</div>
                  </div>
                  <button
                    type="button"
                    className="ws-pill-btn"
                    style={{ background: theme.tonalBg, color: theme.tonalText }}
                    onClick={(e) => {
                      e.stopPropagation();
                      cycle();
                    }}
                  >
                    {cur}
                  </button>
                </div>
              );
            })}
          </div>
        );

      case 'availList':
        return (
          <div className="ws-mini-list">
            <div className="ws-caption" style={{ color: theme.onSurfaceVariant, marginBottom: 4 }}>
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
            </div>
            {SAMPLE_AVAIL.map((s) => (
              <div key={s.name} className="ws-mini-row" style={{ borderColor: `${theme.outline}22` }}>
                <span style={{ color: s.ok ? theme.ok : theme.error, display: 'flex' }}>
                  {s.ok ? <Check size={14} /> : <X size={14} />}
                </span>
                <span style={{ fontSize: 12, fontWeight: 500, color: theme.onSurface, flex: 1 }}>
                  {s.name}
                </span>
                <span style={{ fontSize: 11, color: theme.onSurfaceVariant }}>{s.note}</span>
              </div>
            ))}
          </div>
        );

      case 'proxyList':
        return (
          <div className="ws-mini-list">
            {SAMPLE_PROXIES.map((p) => (
              <div key={p.host} className="ws-mini-row" style={{ borderColor: `${theme.outline}22` }}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 11.5, color: theme.onSurface, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {p.host}
                  </div>
                  <div style={{ fontSize: 10, color: theme.ok }}>{p.ms}</div>
                </div>
                <span className="ws-pill" style={{ background: theme.tonalBg, color: theme.tonalText }}>
                  Добавить
                </span>
              </div>
            ))}
          </div>
        );

      case 'tonePicker': {
        const tones = ctx.design === 'glass' ? GLASS_TONES : SOFT_TONES;
        const activeIdx = ctx.design === 'glass' ? ctx.glassTone : ctx.softTone;
        return (
          <div className="ws-field-block">
            <div className="ws-field-label" style={{ color: theme.onSurfaceVariant }}>
              {node.title}
            </div>
            <div className="ws-tone-row">
              {tones.map((t, i) => (
                <button
                  key={t.id}
                  type="button"
                  title={t.name}
                  className={`ws-tone-swatch ${i === activeIdx ? 'is-active' : ''}`}
                  style={{
                    background:
                      t.swatch.length > 1
                        ? `linear-gradient(135deg, ${t.swatch[0]}, ${t.swatch[1]})`
                        : t.swatch[0],
                    boxShadow: i === activeIdx ? `0 0 0 2px ${theme.bg0}, 0 0 0 4px ${theme.accent}` : undefined,
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (ctx.design !== 'soft' && ctx.design !== 'glass') {
                      ctx.onChangeDesign('soft');
                    }
                    ctx.onChangeTone(i);
                  }}
                />
              ))}
            </div>
          </div>
        );
      }

      case 'modeSwitch':
        return (
          <div className="ws-mode-switch-wrap">
            <div
              className="ws-mode-switch-inner"
              style={{ color: theme.onSurfaceVariant }}
              onClick={(e) => {
                if (!editMode) {
                  e.stopPropagation();
                  ctx.onNavigateScreen(node.checked ? 'screen_simple' : 'tab_start');
                }
              }}
            >
              <InlineEditableText
                value={node.title}
                editMode={editMode}
                onSave={(v) => ctx.onUpdateNode(node.id, { title: v })}
              />
              <span
                className={`ws-switch-track is-mini ${node.checked ? 'is-checked' : ''}`}
                style={{ background: node.checked ? theme.accent : `${theme.outline}55` }}
              >
                <span className="ws-switch-thumb" />
              </span>
            </div>
            {node.subtitle && (
              <div className="ws-version-foot" style={{ color: theme.onSurfaceVariant }}>
                {node.subtitle}
              </div>
            )}
          </div>
        );

      case 'divider':
        return <div className="ws-divider" style={{ background: `${theme.outline}33` }} />;

      default:
        return null;
    }
  };

  return (
    <div
      className={[
        'ws-node-wrap',
        editMode ? 'is-edit' : '',
        isSelected ? 'is-selected' : '',
        isDragging ? 'is-dragging' : '',
        node.hidden ? 'is-hidden-node' : '',
        dropPos === 'before' ? 'drop-before' : '',
        dropPos === 'after' ? 'drop-after' : '',
        dropPos === 'inside' ? 'drop-inside' : '',
      ]
        .filter(Boolean)
        .join(' ')}
      draggable={editMode}
      onDragStart={handleDragStart}
      onDragOver={handleDragOver}
      onDragEnd={ctx.onDragEnd}
      onDrop={handleDrop}
      onClick={(e) => {
        if (editMode) {
          e.stopPropagation();
          ctx.onSelect(node.id);
        }
      }}
    >
      {dropPos === 'inside' && (
        <div className="ws-drop-inside-banner">
          Вложить внутрь «{node.title}»
        </div>
      )}

      {editMode && (
        <div className="ws-node-toolbar" onClick={(e) => e.stopPropagation()}>
          <span className="ws-tb-drag" title="Перетащите для переноса или вложения">
            <GripVertical size={12} />
          </span>
          <button
            type="button"
            className="ws-tb-btn"
            title="Переместить выше"
            onClick={() => ctx.onNudgeNode(node.id, -1)}
          >
            <ArrowUp size={11} />
          </button>
          <button
            type="button"
            className="ws-tb-btn"
            title="Переместить ниже"
            onClick={() => ctx.onNudgeNode(node.id, 1)}
          >
            <ArrowDown size={11} />
          </button>
          {canAcceptInside && (
            <button
              type="button"
              className="ws-tb-btn"
              title="Добавить пункт внутрь"
              onClick={() => ctx.onQuickAddChild(node.id)}
            >
              <Plus size={11} />
            </button>
          )}
          <button
            type="button"
            className="ws-tb-btn"
            title={node.hidden ? 'Показать' : 'Скрыть'}
            onClick={() => ctx.onUpdateNode(node.id, { hidden: !node.hidden })}
          >
            <EyeOff size={11} />
          </button>
          <button
            type="button"
            className="ws-tb-btn is-danger"
            title="Удалить элемент"
            onClick={() => ctx.onDeleteNode(node.id)}
          >
            <Trash2 size={11} />
          </button>
        </div>
      )}

      {renderBody()}
    </div>
  );
}
