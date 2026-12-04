import React, { useMemo, useState } from 'react';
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
} from 'lucide-react';
import { isContainerNode, listAllContainers } from '../model/treeOps';
import type { ElementVariant, NodeKind, UIElement } from '../model/types';

interface InspectorPanelProps {
  screens: UIElement[];
  selected: UIElement | null;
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

export function InspectorPanel({
  screens,
  selected,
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

  const containers = useMemo(() => listAllContainers(screens), [screens]);

  if (!selected) {
    return (
      <aside className="studio-sidebar-right">
        <div className="panel-header">
          <div className="panel-title">Свойства элемента</div>
        </div>
        <div className="inspector-empty">
          <p>Выберите любой экран, пункт меню, кнопку или текст на телефоне или в дереве слева.</p>
          <ul>
            <li><strong>Двойной клик</strong> по тексту на экране — быстрая правка прямо на месте.</li>
            <li><strong>Перетаскивание</strong> — меняйте порядок или бросайте внутрь другого меню/вкладки.</li>
            <li><strong>Shift + перетаскивание</strong> на телефоне (или центр строки в дереве) — вложить внутрь любого пункта!</li>
          </ul>
        </div>
      </aside>
    );
  }

  const isContainer = isContainerNode(selected);
  const canMove = selected.kind !== 'screen';

  return (
    <aside className="studio-sidebar-right">
      <div className="panel-header">
        <div>
          <div className="panel-title">Инспектор</div>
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
          {canMove && (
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

        {/* Type switcher (for non-screens) */}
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

        {/* Options editor for spinner / toggleGroup */}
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

        {/* Quick Move Into ANY screen/accordion/card */}
        {canMove && (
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
          {selected.kind !== 'screen' && isContainer && (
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
                    selected.kind === 'screen' ? true : isContainer ? addModeInside : false,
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
          <button
            type="button"
            className="insp-action-btn"
            onClick={() => onDuplicate(selected.id)}
          >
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
          <button
            type="button"
            className="insp-action-btn is-danger"
            onClick={() => onDelete(selected.id)}
          >
            <Trash2 size={13} /> Удалить
          </button>
        </div>
      </div>
    </aside>
  );
}
