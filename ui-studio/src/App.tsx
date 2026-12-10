import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Undo2,
  Redo2,
  Eye,
  Pencil,
  Sun,
  Moon,
  Save,
  RotateCcw,
  Download,
} from 'lucide-react';
import { DEFAULT_ANIMATIONS, DEFAULT_MEDIA, INITIAL_LAYOUT } from './model/initialLayout';
import { resolvePhoneTheme } from './model/themes';
import {
  cloneLayout,
  computeDiff,
  deleteNodeInLayout,
  duplicateNodeInLayout,
  findNode,
  genId,
  generateMigrationMarkdown,
  insertNewNode,
  moveNodeInLayout,
  nudgeNode,
  promoteNodeOut,
  updateNodeInLayout,
} from './model/treeOps';
import type {
  AnimationConfig,
  AppLayout,
  DesignKind,
  DropPosition,
  MediaConfig,
  NodeKind,
  ThemeMode,
  TunnelSimState,
  UIElement,
} from './model/types';
import { StructureTree } from './components/StructureTree';
import { PhoneFrame } from './components/PhoneFrame';
import { InspectorPanel } from './components/InspectorPanel';
import { ExportModal } from './components/ExportModal';
import type { NodeInteractionCtx } from './components/PhoneNodeRenderer';

const STORAGE_KEY = 'wilyscout_ui_studio_layout_v1';

function makeNewNode(kind: NodeKind): UIElement {
  const baseId = genId(kind);
  switch (kind) {
    case 'accordion':
      return {
        id: baseId,
        kind: 'accordion',
        title: 'Новый пункт меню',
        subtitle: 'Нажмите, чтобы раскрыть вложенные пункты',
        icon: 'settings',
        expanded: true,
        children: [],
      };
    case 'card':
      return {
        id: baseId,
        kind: 'card',
        title: 'Новая карточка',
        subtitle: 'Описание карточки',
        children: [],
      };
    case 'section':
      return {
        id: baseId,
        kind: 'section',
        title: 'Новый раздел',
        children: [],
      };
    case 'button':
      return {
        id: baseId,
        kind: 'button',
        variant: 'tonal',
        title: 'Новая кнопка',
      };
    case 'switch':
      return {
        id: baseId,
        kind: 'switch',
        title: 'Новый переключатель',
        checked: false,
      };
    case 'checkbox':
      return {
        id: baseId,
        kind: 'checkbox',
        title: 'Новый пункт выбора',
        checked: false,
      };
    case 'radio':
      return {
        id: baseId,
        kind: 'radio',
        title: 'Вариант стратегии',
        checked: false,
      };
    case 'toggleGroup':
      return {
        id: baseId,
        kind: 'toggleGroup',
        title: 'Выбор режима',
        options: ['Вариант A', 'Вариант B'],
        selectedOption: 0,
      };
    case 'spinner':
      return {
        id: baseId,
        kind: 'spinner',
        title: 'Выпадающий список',
        options: ['Пункт 1', 'Пункт 2', 'Пункт 3'],
        selectedOption: 0,
      };
    case 'input':
      return {
        id: baseId,
        kind: 'input',
        title: 'Поле ввода',
        value: '',
        subtitle: 'Подсказка под полем',
      };
    case 'divider':
      return {
        id: baseId,
        kind: 'divider',
        title: 'Разделитель',
      };
    case 'metricCard':
      return {
        id: baseId,
        kind: 'metricCard',
        title: 'Показатель',
        value: 'Значение',
        badge: 'Открыть ›',
        icon: 'server',
      };
    default:
      return {
        id: baseId,
        kind: 'text',
        variant: 'status',
        title: 'Новый текстовый блок',
      };
  }
}

export default function App() {
  const [layout, setLayout] = useState<AppLayout>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as AppLayout;
        if (parsed && Array.isArray(parsed.screens) && parsed.screens.length > 0) {
          return parsed;
        }
      }
    } catch {
      // ignore storage errors
    }
    return cloneLayout(INITIAL_LAYOUT);
  });

  const [history, setHistory] = useState<AppLayout[]>([]);
  const [future, setFuture] = useState<AppLayout[]>([]);

  const [activeScreenId, setActiveScreenId] = useState<string>('tab_start');
  const [selectedId, setSelectedId] = useState<string | null>('card_connect');
  const [editMode, setEditMode] = useState<boolean>(true);
  const [design, setDesign] = useState<DesignKind>('premium');
  const [themeMode, setThemeMode] = useState<ThemeMode>('dark');
  const [softTone, setSoftTone] = useState<number>(0);
  const [glassTone, setGlassTone] = useState<number>(0);
  const [simState, setSimState] = useState<TunnelSimState>('connecting');
  const [rightTab, setRightTab] = useState<'element' | 'visuals'>('visuals');
  const [flashNonce, setFlashNonce] = useState<number>(0);

  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<{ id: string; pos: DropPosition } | null>(null);
  const [showExport, setShowExport] = useState<boolean>(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2400);
  }, []);

  // Load saved repo layout on first mount if localStorage is empty
  useEffect(() => {
    if (localStorage.getItem(STORAGE_KEY)) return;
    fetch('/api/layout')
      .then((r) => (r.ok && r.status === 200 ? r.json() : null))
      .then((data) => {
        if (data && Array.isArray(data.screens) && data.screens.length > 0) {
          setLayout(data);
        }
      })
      .catch(() => {});
  }, []);

  // Persist to localStorage
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(layout));
    } catch {
      // ignore quota errors
    }
  }, [layout]);

  const commit = useCallback((nextLayout: AppLayout) => {
    setLayout((prev) => {
      if (prev === nextLayout) return prev;
      setHistory((h) => [...h.slice(-39), prev]);
      setFuture([]);
      return nextLayout;
    });
  }, []);

  const handleUndo = useCallback(() => {
    setHistory((h) => {
      if (h.length === 0) return h;
      const prev = h[h.length - 1];
      setFuture((f) => [layout, ...f.slice(0, 39)]);
      setLayout(prev);
      return h.slice(0, -1);
    });
  }, [layout]);

  const handleRedo = useCallback(() => {
    setFuture((f) => {
      if (f.length === 0) return f;
      const next = f[0];
      setHistory((h) => [...h, layout]);
      setLayout(next);
      return f.slice(1);
    });
  }, [layout]);

  // Keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
        e.preventDefault();
        if (e.shiftKey) handleRedo();
        else handleUndo();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'y') {
        e.preventDefault();
        handleRedo();
      } else if (e.key === 'Escape') {
        setSelectedId(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [handleUndo, handleRedo]);

  const activeScreen = useMemo(
    () => layout.screens.find((s) => s.id === activeScreenId) || layout.screens[0],
    [layout.screens, activeScreenId]
  );

  const selectedNode = useMemo(
    () => (selectedId ? findNode(layout.screens, selectedId) : null),
    [layout.screens, selectedId]
  );

  const phoneTheme = useMemo(
    () => resolvePhoneTheme(design, themeMode, softTone, glassTone),
    [design, themeMode, softTone, glassTone]
  );

  const diffCount = useMemo(() => computeDiff(INITIAL_LAYOUT, layout).length, [layout]);

  const handleUpdateNode = useCallback(
    (id: string, patch: Partial<UIElement>) => {
      commit(updateNodeInLayout(layout, id, (n) => ({ ...n, ...patch })));
    },
    [layout, commit]
  );

  const handleDeleteNode = useCallback(
    (id: string) => {
      const next = deleteNodeInLayout(layout, id);
      if (next !== layout) {
        commit(next);
        if (selectedId === id) setSelectedId(null);
        showToast('Элемент удалён (Ctrl+Z — вернуть)');
      }
    },
    [layout, commit, selectedId, showToast]
  );

  const handleDuplicateNode = useCallback(
    (id: string) => {
      const res = duplicateNodeInLayout(layout, id);
      commit(res.layout);
      if (res.newId) setSelectedId(res.newId);
      showToast('Создана копия элемента');
    },
    [layout, commit, showToast]
  );

  const handleNudgeNode = useCallback(
    (id: string, dir: -1 | 1) => {
      const next = nudgeNode(layout, id, dir);
      if (next !== layout) commit(next);
    },
    [layout, commit]
  );

  const handlePromoteOut = useCallback(
    (id: string) => {
      const next = promoteNodeOut(layout, id);
      if (next !== layout) {
        commit(next);
        showToast('Элемент вынесен на уровень выше');
      }
    },
    [layout, commit, showToast]
  );

  const handleDropMove = useCallback(
    (targetId: string, pos: DropPosition) => {
      if (!draggingId || draggingId === targetId) {
        setDraggingId(null);
        setDropTarget(null);
        return;
      }
      const next = moveNodeInLayout(layout, draggingId, targetId, pos);
      setDraggingId(null);
      setDropTarget(null);
      if (next !== layout) {
        commit(next);
        const tgt = findNode(next.screens, targetId);
        if (pos === 'inside' && tgt) {
          showToast(`Вложено внутрь «${tgt.title}»`);
        } else {
          showToast('Порядок обновлён');
        }
      }
    },
    [draggingId, layout, commit, showToast]
  );

  const handleMoveInto = useCallback(
    (sourceId: string, targetContainerId: string) => {
      const next = moveNodeInLayout(layout, sourceId, targetContainerId, 'inside');
      if (next !== layout) {
        commit(next);
        const tgt = findNode(next.screens, targetContainerId);
        showToast(`Перенесено в «${tgt?.title || 'раздел'}»`);
      }
    },
    [layout, commit, showToast]
  );

  const handleAddElement = useCallback(
    (targetId: string, inside: boolean, kind: NodeKind) => {
      const node = makeNewNode(kind);
      const next = insertNewNode(layout, targetId, inside ? 'inside' : 'after', node);
      commit(next);
      setSelectedId(node.id);
      showToast(`Добавлено: «${node.title}»`);
    },
    [layout, commit, showToast]
  );

  const handleAddTab = useCallback(() => {
    const newTab: UIElement = {
      id: genId('tab'),
      kind: 'screen',
      screenRole: 'tab',
      title: 'Новая вкладка',
      subtitle: 'Пользовательский раздел',
      icon: 'zap',
      children: [
        makeNewNode('accordion'),
      ],
    };
    const next = cloneLayout(layout);
    next.screens.push(newTab);
    commit(next);
    setActiveScreenId(newTab.id);
    setSelectedId(newTab.id);
    showToast('Добавлена новая вкладка в нижнее меню');
  }, [layout, commit, showToast]);

  const handleSaveToRepo = useCallback(async () => {
    const migrationMarkdown = generateMigrationMarkdown(INITIAL_LAYOUT, layout);
    if (import.meta.env.PROD) {
      const blob = new Blob([JSON.stringify(layout, null, 2) + '\n'], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'saved-layout.json';
      a.click();
      URL.revokeObjectURL(url);
      showToast('Скачан saved-layout.json — положи его в ui-studio/ перед сборкой');
      return;
    }
    const resp = await fetch('/api/save-layout', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ layout, migrationMarkdown }),
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    showToast('Сохранено в ui-studio/saved-layout.json и MIGRATION_PLAN.md');
  }, [layout, showToast]);

  const handleReset = useCallback(() => {
    if (!window.confirm('Сбросить все правки и вернуть оригинальный макет WilyScout 1.10.51-beta3-27?')) {
      return;
    }
    commit(cloneLayout(INITIAL_LAYOUT));
    setActiveScreenId('tab_start');
    setSelectedId(null);
    showToast('Макет сброшен к оригиналу 1.10.51-beta3-27');
  }, [commit, showToast]);

  const cycleSimState = useCallback(() => {
    setSimState((s) => (s === 'off' ? 'connecting' : s === 'connecting' ? 'on' : s === 'on' ? 'scanning' : 'off'));
  }, []);

  const animations: AnimationConfig = useMemo(
    () => ({ ...DEFAULT_ANIMATIONS, ...(layout.animations || {}) }),
    [layout.animations]
  );

  const media: MediaConfig = useMemo(
    () => ({ ...DEFAULT_MEDIA, ...(layout.media || {}) }),
    [layout.media]
  );

  const handleChangeAnimations = useCallback(
    (patch: Partial<AnimationConfig>) => {
      commit({ ...layout, animations: { ...animations, ...patch } });
    },
    [layout, animations, commit]
  );

  const handleChangeMedia = useCallback(
    (patch: Partial<MediaConfig>) => {
      commit({ ...layout, media: { ...media, ...patch } });
    },
    [layout, media, commit]
  );

  const nodeCtx: NodeInteractionCtx = {
    theme: phoneTheme,
    design,
    themeMode,
    softTone,
    glassTone,
    animations,
    media,
    flashNonce,
    simState,
    editMode,
    selectedId,
    draggingId,
    dropTarget,
    onSelect: (id) => {
      setSelectedId(id);
      setRightTab('element');
    },
    onUpdateNode: handleUpdateNode,
    onDeleteNode: handleDeleteNode,
    onNudgeNode: handleNudgeNode,
    onQuickAddChild: (parentId) => handleAddElement(parentId, true, 'accordion'),
    onDragStart: (id) => setDraggingId(id),
    onDragOver: (id, pos) =>
      setDropTarget((cur) => (cur?.id === id && cur?.pos === pos ? cur : { id, pos })),
    onDragEnd: () => {
      setDraggingId(null);
      setDropTarget(null);
    },
    onDrop: handleDropMove,
    onToggleSim: cycleSimState,
    onNavigateScreen: (sid) => {
      if (layout.screens.some((s) => s.id === sid)) setActiveScreenId(sid);
    },
    onChangeDesign: setDesign,
    onChangeThemeMode: setThemeMode,
    onChangeTone: (idx) => {
      if (design === 'glass') setGlassTone(idx);
      else setSoftTone(idx);
    },
  };

  return (
    <div className="studio-root">
      {/* Top Studio Toolbar */}
      <header className="studio-topbar">
        <div className="topbar-left">
          <img
            src={media.logoImage || `${import.meta.env.BASE_URL}assets/ic_fox_logo.png`}
            alt="WilyScout"
            className="topbar-logo"
          />
          <div>
            <div className="topbar-title">
              WilyScout UI Studio <span className="version-badge">1.10.51-beta3-27</span>
            </div>
            <div className="topbar-sub">
              Интерактивный макет · перетаскивайте, вкладывайте меню друг в друга и правьте тексты
            </div>
          </div>
        </div>

        <div className="topbar-center">
          <div className="segmented-pill">
            <button
              type="button"
              className={editMode ? 'is-active' : ''}
              onClick={() => setEditMode(true)}
            >
              <Pencil size={13} /> Конструктор
            </button>
            <button
              type="button"
              className={!editMode ? 'is-active' : ''}
              onClick={() => setEditMode(false)}
            >
              <Eye size={13} /> Превью
            </button>
          </div>

          <select
            className="tb-select"
            value={design}
            onChange={(e) => setDesign(e.target.value as DesignKind)}
            title="Дизайн WilyScout"
          >
            <option value="premium">Премиум</option>
            <option value="soft">Нежный</option>
            <option value="glass">Стекло</option>
            <option value="classic">Классический</option>
          </select>

          <button
            type="button"
            className="tb-btn"
            title="Светлая / тёмная тема"
            onClick={() => setThemeMode((m) => (m === 'dark' ? 'light' : 'dark'))}
          >
            {themeMode === 'dark' ? <Moon size={14} /> : <Sun size={14} />}
          </button>

          <div className="segmented-pill" title="Анимация состояния туннеля">
            {(
              [
                ['off', 'Выкл'],
                ['connecting', 'Подкл…'],
                ['on', 'Вкл ✨'],
                ['scanning', 'Подбор'],
              ] as [TunnelSimState, string][]
            ).map(([st, lbl]) => (
              <button
                key={st}
                type="button"
                className={simState === st ? 'is-active' : ''}
                onClick={() => setSimState(st)}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        <div className="topbar-right">
          <button
            type="button"
            className="tb-btn"
            disabled={history.length === 0}
            title="Отменить (Ctrl+Z)"
            onClick={handleUndo}
          >
            <Undo2 size={14} />
          </button>
          <button
            type="button"
            className="tb-btn"
            disabled={future.length === 0}
            title="Повторить (Ctrl+Y)"
            onClick={handleRedo}
          >
            <Redo2 size={14} />
          </button>
          <button
            type="button"
            className="tb-btn"
            title="Сбросить к оригиналу 1.10.51-beta3-27"
            onClick={handleReset}
          >
            <RotateCcw size={14} />
          </button>
          <button
            type="button"
            className="tb-btn"
            onClick={() => handleSaveToRepo().catch((e) => showToast(`Ошибка: ${e}`))}
            title="Сохранить макет и план переноса в файлы ветки репозитория"
          >
            <Save size={14} /> Сохранить
          </button>
          <button
            type="button"
            className="tb-btn is-accent"
            onClick={() => setShowExport(true)}
          >
            <Download size={14} /> Перенести ({diffCount})
          </button>
        </div>
      </header>

      {/* Main 3-Pane Studio Workspace */}
      <div className="studio-workspace">
        <StructureTree
          screens={layout.screens}
          activeScreenId={activeScreen.id}
          selectedId={selectedId}
          draggingId={draggingId}
          onSelect={(id, screenId) => {
            setActiveScreenId(screenId);
            setSelectedId(id);
            setRightTab('element');
          }}
          onDragStart={(id) => setDraggingId(id)}
          onDragEnd={() => {
            setDraggingId(null);
            setDropTarget(null);
          }}
          onDrop={handleDropMove}
          onAddTab={handleAddTab}
          onQuickAddChild={(parentId) => handleAddElement(parentId, true, 'accordion')}
        />

        <main className="studio-canvas">
          <PhoneFrame
            layout={layout}
            activeScreen={activeScreen}
            ctx={nodeCtx}
            onSelectScreen={(sid) => setActiveScreenId(sid)}
            onAddTab={handleAddTab}
            onUpdateLayoutMeta={(patch) => commit({ ...layout, ...patch })}
            onDropOnScreenEnd={(screenId) => handleDropMove(screenId, 'inside')}
            onDropOnTab={(tabId, pos = 'inside') => {
              handleDropMove(tabId, pos);
              if (pos === 'inside') setActiveScreenId(tabId);
            }}
          />
        </main>

        <InspectorPanel
          screens={layout.screens}
          selected={selectedNode}
          rightTab={rightTab}
          onChangeRightTab={setRightTab}
          animations={animations}
          media={media}
          onChangeAnimations={handleChangeAnimations}
          onChangeMedia={handleChangeMedia}
          onResetAnimations={() => {
            commit({ ...layout, animations: { ...DEFAULT_ANIMATIONS } });
            showToast('Анимации сброшены к стандартным');
          }}
          onResetMedia={() => {
            commit({ ...layout, media: { ...DEFAULT_MEDIA } });
            showToast('Картинки сброшены к стандартным');
          }}
          onPreviewState={setSimState}
          onReplayFlash={() => setFlashNonce((n) => n + 1)}
          onUpdate={handleUpdateNode}
          onDelete={handleDeleteNode}
          onDuplicate={handleDuplicateNode}
          onNudge={handleNudgeNode}
          onPromoteOut={handlePromoteOut}
          onMoveInto={handleMoveInto}
          onAddElement={handleAddElement}
        />
      </div>

      {showExport && (
        <ExportModal
          original={INITIAL_LAYOUT}
          current={layout}
          onClose={() => setShowExport(false)}
          onImportJson={(imported) => {
            commit(imported);
            setActiveScreenId(imported.screens[0]?.id || 'tab_start');
            showToast('Макет загружен из JSON');
          }}
          onSaveToRepo={handleSaveToRepo}
        />
      )}

      {toast && <div className="studio-toast">{toast}</div>}
    </div>
  );
}
