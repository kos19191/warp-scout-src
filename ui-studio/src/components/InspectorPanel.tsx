import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowUp,
  ArrowDown,
  CornerUpLeft,
  Copy,
  Trash2,
  Eye,
  EyeOff,
  Plus,
  FolderInput,
  Code2,
  Sparkles,
  SlidersHorizontal,
  Upload,
  RotateCcw,
} from 'lucide-react';
import { isContainerNode, listAllContainers } from '../model/treeOps';
import type {
  AnimationConfig,
  ElementVariant,
  MediaConfig,
  NodeKind,
  TunnelSimState,
  UIElement,
} from '../model/types';
import { AppIcon, ICON_CHOICES } from './Icons';
import { VisualStudioPanel, readImageFileAsDataUrl } from './VisualStudioPanel';

interface InspectorPanelProps {
  screens: UIElement[];
  selected: UIElement | null;
  rightTab: 'element' | 'visuals';
  onChangeRightTab: (tab: 'element' | 'visuals') => void;
  animations: AnimationConfig;
  media: MediaConfig;
  onChangeAnimations: (patch: Partial<AnimationConfig>) => void;
  onChangeMedia: (patch: Partial<MediaConfig>) => void;
  onResetAnimations: () => void;
  onResetMedia: () => void;
  onPreviewState: (state: TunnelSimState) => void;
  onReplayFlash: () => void;
  onUpdate: (id: string, patch: Partial<UIElement>) => void;
  onDelete: (id: string) => void;
  onDuplicate: (id: string) => void;
  onNudge: (id: string, dir: -1 | 1) => void;
  onPromoteOut: (id: string) => void;
  onMoveInto: (sourceId: string, targetContainerId: string) => void;
  onAddElement: (targetId: string, inside: boolean, kind: NodeKind) => void;
}

const KIND_OPTIONS: { value: NodeKind; label: string }[] = [
  { value: 'accordion', label: 'Раскрывающееся меню (Accordion)' },
  { value: 'card', label: 'Карточка (Card)' },
  { value: 'section', label: 'Раздел с заголовком (Section)' },
  { value: 'row', label: 'Горизонтальный ряд (2 колонки)' },
  { value: 'button', label: 'Кнопка (Button)' },
  { value: 'switch', label: 'Переключатель (Switch)' },
  { value: 'checkbox', label: 'Чекбокс (CheckBox)' },
  { value: 'radio', label: 'Радиокнопка (Radio)' },
  { value: 'toggleGroup', label: 'Сегментированный выбор (Toggle)' },
  { value: 'spinner', label: 'Выпадающий список (Spinner)' },
  { value: 'input', label: 'Поле ввода (Input)' },
  { value: 'text', label: 'Текст / Подпись / Заголовок' },
  { value: 'metricCard', label: 'Плитка состояния (Metric Card)' },
  { value: 'divider', label: 'Разделительная линия' },
];

const ADD_PRESETS: { kind: NodeKind; label: string }[] = [
  { kind: 'accordion', label: '+ Меню' },
  { kind: 'card', label: '+ Карточка' },
  { kind: 'button', label: '+ Кнопка' },
  { kind: 'switch', label: '+ Тумблер' },
  { kind: 'text', label: '+ Текст' },
  { kind: 'input', label: '+ Поле' },
  { kind: 'spinner', label: '+ Список' },
  { kind: 'toggleGroup', label: '+ Выбор' },
  { kind: 'checkbox', label: '+ Чекбокс' },
  { kind: 'divider', label: '+ Линия' },
];

const ICON_CAPABLE_KINDS: ReadonlySet<NodeKind> = new Set([
  'screen',
  'accordion',
  'card',
  'metricCard',
  'button',
]);

export function InspectorPanel({
  screens,
  selected,
  rightTab,
  onChangeRightTab,
  animations,
  media,
  onChangeAnimations,
  onChangeMedia,
  onResetAnimations,
  onResetMedia,
  onPreviewState,
  onReplayFlash,
  onUpdate,
  onDelete,
  onDuplicate,
  onNudge,
  onPromoteOut,
  onMoveInto,
  onAddElement,
}: InspectorPanelProps) {
  const [moveTarget, setMoveTarget] = useState('');
  const [addModeInside, setAddModeInside] = useState(true);
  const iconFileRef = useRef<HTMLInputElement>(null);

  const containers = useMemo(() => listAllContainers(screens), [screens]);

  const handleUploadNodeIcon = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !selected) return;
    try {
      const dataUrl = await readImageFileAsDataUrl(file, 160);
      onUpdate(selected.id, { customIcon: dataUrl });
    } catch {
      alert('Не удалось загрузить иконку.');
    }
  };

  return (
    <aside className="studio-sidebar-right">
      {/* Right panel mode tabs */}
      <div className="right-panel-tabs">
        <button
          type="button"
          className={rightTab === 'element' ? 'is-active' : ''}
          onClick={() => onChangeRightTab('element')}
        >
          <SlidersHorizontal size={13} /> Элемент
        </button>
        <button
          type="button"
          className={rightTab === 'visuals' ? 'is-active' : ''}
          onClick={() => onChangeRightTab('visuals')}
        >
          <Sparkles size={13} /> Анимации и картинки
        </button>
      </div>

      {rightTab === 'visuals' ? (
        <VisualStudioPanel
          animations={animations}
          media={media}
          onChangeAnimations={onChangeAnimations}
          onChangeMedia={onChangeMedia}
          onResetAnimations={onResetAnimations}
          onResetMedia={onResetMedia}
          onPreviewState={onPreviewState}
          onReplayFlash={onReplayFlash}
        />
      ) : !selected ? (
        <div className="inspector-empty">
          <p>Выберите любой экран, пункт меню, кнопку или текст на телефоне или в дереве слева.</p>
          <ul>
            <li><strong>Двойной клик</strong> по тексту на экране — быстрая правка прямо на месте.</li>
            <li><strong>Перетаскивание</strong> — меняйте порядок или бросайте внутрь другого меню/вкладки.</li>
            <li>Во вкладке <strong>«Анимации и картинки»</strong> выше можно менять анимации, скорость, цвета, логотип, щит и обои.</li>
          </ul>
        </div>
      ) : (
        <>
          <div className="panel-header">
            <div>
              <div className="panel-title">{selected.title.slice(0, 26)}</div>
              <div className="panel-hint">{selected.kind === 'screen' ? 'Экран / Вкладка' : selected.kind}</div>
            </div>
            <div style={{ display: 'flex', gap: 4 }}>
              <button
                type="button"
                className="icon-action-btn"
                title="Переместить выше"
                onClick={() => onNudge(selected.id, -1)}
              >
                <ArrowUp size={14} />
              </button>
              <button
                type="button"
                className="icon-action-btn"
                title="Переместить ниже"
                onClick={() => onNudge(selected.id, 1)}
              >
                <ArrowDown size={14} />
              </button>
              {selected.kind !== 'screen' && (
                <button
                  type="button"
                  className="icon-action-btn"
                  title="Вытащить на уровень выше"
                  onClick={() => onPromoteOut(selected.id)}
                >
                  <CornerUpLeft size={14} />
                </button>
              )}
            </div>
          </div>

          <div className="inspector-scroll">
            {/* Android Metadata */}
            {(selected.androidId || selected.stringKey) && (
              <div className="inspector-meta-box">
                <Code2 size={13} />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  {selected.androidId && (
                    <span>
                      id: <code>@+id/{selected.androidId}</code>
                    </span>
                  )}
                  {selected.stringKey && (
                    <span>
                      string: <code>@string/{selected.stringKey}</code>
                    </span>
                  )}
                </div>
              </div>
            )}

            {/* Primary text */}
            <div className="insp-field">
              <label className="insp-label">Название / Текст</label>
              <textarea
                className="insp-textarea"
                rows={selected.title.length > 50 ? 3 : 2}
                value={selected.title}
                onChange={(e) => onUpdate(selected.id, { title: e.target.value })}
              />
            </div>

            {/* Subtitle */}
            {selected.kind !== 'divider' && (
              <div className="insp-field">
                <label className="insp-label">Подпись / Описание (необязательно)</label>
                <textarea
                  className="insp-textarea"
                  rows={2}
                  value={selected.subtitle || ''}
                  placeholder="Краткое описание под заголовком…"
                  onChange={(e) => onUpdate(selected.id, { subtitle: e.target.value || undefined })}
                />
              </div>
            )}

            {/* Icon / Custom image for menu item, tab, card, button */}
            {ICON_CAPABLE_KINDS.has(selected.kind) && (
              <div className="insp-field">
                <label className="insp-label">Иконка / своя картинка</label>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <div className="media-thumb-box" style={{ width: 32, height: 32 }}>
                    <AppIcon name={selected.icon} customIcon={selected.customIcon} size={18} color="#ff8a1f" />
                  </div>
                  <select
                    className="insp-select"
                    value={selected.icon || ''}
                    onChange={(e) =>
                      onUpdate(selected.id, {
                        icon: e.target.value || undefined,
                        customIcon: undefined,
                      })
                    }
                  >
                    <option value="">Без иконки</option>
                    {ICON_CHOICES.map((ic) => (
                      <option key={ic.key} value={ic.key}>
                        {ic.label}
                      </option>
                    ))}
                  </select>
                  <input
                    ref={iconFileRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/svg+xml"
                    style={{ display: 'none' }}
                    onChange={handleUploadNodeIcon}
                  />
                  <button
                    type="button"
                    className="icon-action-btn"
                    title="Загрузить свою картинку-иконку (PNG/SVG)"
                    onClick={() => iconFileRef.current?.click()}
                  >
                    <Upload size={13} />
                  </button>
                  {selected.customIcon && (
                    <button
                      type="button"
                      className="icon-action-btn"
                      title="Убрать свою картинку"
                      onClick={() => onUpdate(selected.id, { customIcon: undefined })}
                    >
                      <RotateCcw size={13} />
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Value & Badge */}
            {(selected.kind === 'input' || selected.kind === 'metricCard') && (
              <div className="insp-field">
                <label className="insp-label">Значение</label>
                <input
                  type="text"
                  className="insp-input"
                  value={selected.value || ''}
                  onChange={(e) => onUpdate(selected.id, { value: e.target.value })}
                />
              </div>
            )}

            {(selected.kind === 'card' || selected.kind === 'metricCard' || selected.kind === 'text') && (
              <div className="insp-field">
                <label className="insp-label">Бейдж / Действие справа</label>
                <input
                  type="text"
                  className="insp-input"
                  value={selected.badge || ''}
                  placeholder="Напр.: Изменить ›"
                  onChange={(e) => onUpdate(selected.id, { badge: e.target.value || undefined })}
                />
              </div>
            )}

            {/* Type switcher */}
            {selected.kind !== 'screen' && (
              <div className="insp-field">
                <label className="insp-label">Тип элемента</label>
                <select
                  className="insp-select"
                  value={selected.kind}
                  onChange={(e) => {
                    const nextKind = e.target.value as NodeKind;
                    const patch: Partial<UIElement> = { kind: nextKind };
                    if (nextKind === 'accordion' && !selected.children) {
                      patch.children = [];
                      patch.expanded = true;
                    }
                    if ((nextKind === 'spinner' || nextKind === 'toggleGroup') && !selected.options) {
                      patch.options = ['Вариант 1', 'Вариант 2'];
                      patch.selectedOption = 0;
                    }
                    onUpdate(selected.id, patch);
                  }}
                >
                  {KIND_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
            )}

            {/* Variant switcher */}
            {(selected.kind === 'button' || selected.kind === 'text') && (
              <div className="insp-field">
                <label className="insp-label">Стиль оформления</label>
                <select
                  className="insp-select"
                  value={selected.variant || (selected.kind === 'button' ? 'filled' : 'status')}
                  onChange={(e) => onUpdate(selected.id, { variant: e.target.value as ElementVariant })}
                >
                  {selected.kind === 'button' ? (
                    <>
                      <option value="filled">Основная (Filled)</option>
                      <option value="tonal">Тональная (Tonal)</option>
                      <option value="outlined">Контурная (Outlined)</option>
                      <option value="text">Текстовая (Text)</option>
                      <option value="danger">Опасная (Красная)</option>
                    </>
                  ) : (
                    <>
                      <option value="status">Обычный текст</option>
                      <option value="header">Заголовок раздела</option>
                      <option value="caption">Мелкая подпись (Caption)</option>
                      <option value="mono">Моноширинный (Лог / Код)</option>
                    </>
                  )}
                </select>
              </div>
            )}

            {/* Options editor */}
            {(selected.kind === 'spinner' || selected.kind === 'toggleGroup') && (
              <div className="insp-field">
                <label className="insp-label">Варианты (по одному в строке)</label>
                <textarea
                  className="insp-textarea"
                  rows={4}
                  value={(selected.options || []).join('\n')}
                  onChange={(e) => {
                    const opts = e.target.value.split('\n').filter((x) => x.length > 0);
                    onUpdate(selected.id, { options: opts.length ? opts : ['Вариант 1'] });
                  }}
                />
              </div>
            )}

            {/* Quick Move */}
            {selected.kind !== 'screen' && (
              <div className="insp-section-box">
                <div className="insp-section-title">
                  <FolderInput size={13} /> Перенести в другой раздел / меню
                </div>
                <div className="insp-move-row">
                  <select
                    className="insp-select"
                    value={moveTarget}
                    onChange={(e) => setMoveTarget(e.target.value)}
                  >
                    <option value="">Выберите экран или меню…</option>
                    {containers
                      .filter((c) => c.id !== selected.id)
                      .map((c) => (
                        <option key={c.id} value={c.id}>
                          {'\u00A0'.repeat(c.depth * 3)}
                          {c.depth === 0 ? '📱 ' : '↳ '}
                          {c.label}
                        </option>
                      ))}
                  </select>
                  <button
                    type="button"
                    className="insp-btn-primary"
                    disabled={!moveTarget}
                    onClick={() => {
                      if (moveTarget) {
                        onMoveInto(selected.id, moveTarget);
                        setMoveTarget('');
                      }
                    }}
                  >
                    ОК
                  </button>
                </div>
              </div>
            )}

            {/* Add new element */}
            <div className="insp-section-box">
              <div className="insp-section-title">
                <Plus size={13} /> Добавить элемент
              </div>
              {selected.kind !== 'screen' && isContainerNode(selected) && (
                <div className="insp-mini-tabs">
                  <button
                    type="button"
                    className={addModeInside ? 'is-active' : ''}
                    onClick={() => setAddModeInside(true)}
                  >
                    Внутрь «{selected.title.slice(0, 14)}»
                  </button>
                  <button
                    type="button"
                    className={!addModeInside ? 'is-active' : ''}
                    onClick={() => setAddModeInside(false)}
                  >
                    Рядом (ниже)
                  </button>
                </div>
              )}
              <div className="insp-add-grid">
                {ADD_PRESETS.map((p) => (
                  <button
                    key={p.kind}
                    type="button"
                    className="insp-add-chip"
                    onClick={() =>
                      onAddElement(
                        selected.id,
                        selected.kind === 'screen' ? true : isContainerNode(selected) ? addModeInside : false,
                        p.kind
                      )
                    }
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Actions */}
            <div className="insp-actions-grid">
              <button type="button" className="insp-action-btn" onClick={() => onDuplicate(selected.id)}>
                <Copy size={13} /> Дублировать
              </button>
              <button
                type="button"
                className="insp-action-btn"
                onClick={() => onUpdate(selected.id, { hidden: !selected.hidden })}
              >
                {selected.hidden ? <Eye size={13} /> : <EyeOff size={13} />}
                {selected.hidden ? 'Показать' : 'Скрыть'}
              </button>
              <button type="button" className="insp-action-btn is-danger" onClick={() => onDelete(selected.id)}>
                <Trash2 size={13} /> Удалить
              </button>
            </div>
          </div>
        </>
      )}
    </aside>
  );
}
