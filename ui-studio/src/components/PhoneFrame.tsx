import React, { useState } from 'react';
import { ArrowLeft, HelpCircle, RefreshCw, Wifi, Battery, Plus } from 'lucide-react';
import type { AppLayout, DropPosition, UIElement } from '../model/types';
import { AppIcon } from './Icons';
import { PhoneNodeRenderer, type NodeInteractionCtx } from './PhoneNodeRenderer';

interface PhoneFrameProps {
  layout: AppLayout;
  activeScreen: UIElement;
  ctx: NodeInteractionCtx;
  onSelectScreen: (screenId: string) => void;
  onAddTab: () => void;
  onUpdateLayoutMeta: (patch: Partial<AppLayout>) => void;
  onDropOnScreenEnd: (screenId: string) => void;
  onDropOnTab: (tabId: string, pos?: DropPosition) => void;
}

export function PhoneFrame({
  layout,
  activeScreen,
  ctx,
  onSelectScreen,
  onAddTab,
  onUpdateLayoutMeta,
  onDropOnScreenEnd,
  onDropOnTab,
}: PhoneFrameProps) {
  const { theme, editMode, simState, draggingId } = ctx;
  const [hoverTabId, setHoverTabId] = useState<string | null>(null);
  const [editingBrand, setEditingBrand] = useState(false);
  const [editingStatus, setEditingStatus] = useState(false);

  const tabScreens = layout.screens.filter((s) => s.screenRole === 'tab');
  const simpleScreen = layout.screens.find((s) => s.screenRole === 'simple');
  const routeScreen = layout.screens.find((s) => s.screenRole === 'route');

  const isAdvanced = activeScreen.screenRole === 'tab';
  const logoSrc = ctx.media.logoImage || `${import.meta.env.BASE_URL}assets/ic_fox_logo.png`;

  const bgGradient = theme.isClassic
    ? theme.bg0
    : `radial-gradient(ellipse 90% 45% at 50% 24%, ${ctx.animations.accentOverride || theme.accent}24, transparent 70%), linear-gradient(180deg, ${theme.bg0} 0%, ${theme.bg1} 100%)`;

  return (
    <div className="phone-stage">
      {/* Mode quick pills above phone */}
      <div className="phone-mode-pills">
        {simpleScreen && (
          <button
            type="button"
            className={`mode-pill ${activeScreen.id === simpleScreen.id ? 'is-active' : ''}`}
            onClick={() => onSelectScreen(simpleScreen.id)}
            onDragOver={(e) => {
              if (editMode && draggingId) {
                e.preventDefault();
                setHoverTabId(simpleScreen.id);
              }
            }}
            onDragLeave={() => setHoverTabId(null)}
            onDrop={(e) => {
              e.preventDefault();
              setHoverTabId(null);
              onDropOnTab(simpleScreen.id, 'inside');
            }}
            style={hoverTabId === simpleScreen.id ? { outline: '2px solid #ff8a1f' } : undefined}
          >
            Упрощённый
          </button>
        )}
        {routeScreen && (
          <button
            type="button"
            className={`mode-pill ${activeScreen.id === routeScreen.id ? 'is-active' : ''}`}
            onClick={() => onSelectScreen(routeScreen.id)}
            onDragOver={(e) => {
              if (editMode && draggingId) {
                e.preventDefault();
                setHoverTabId(routeScreen.id);
              }
            }}
            onDragLeave={() => setHoverTabId(null)}
            onDrop={(e) => {
              e.preventDefault();
              setHoverTabId(null);
              onDropOnTab(routeScreen.id, 'inside');
            }}
            style={hoverTabId === routeScreen.id ? { outline: '2px solid #ff8a1f' } : undefined}
          >
            Маршрут
          </button>
        )}
        {tabScreens[0] && (
          <button
            type="button"
            className={`mode-pill ${isAdvanced ? 'is-active' : ''}`}
            onClick={() => onSelectScreen(isAdvanced ? activeScreen.id : tabScreens[0].id)}
          >
            Расширенный ({tabScreens.length} вкл.)
          </button>
        )}
      </div>

      {/* Device Bezel */}
      <div className="phone-bezel">
        <div
          className="phone-screen"
          style={{ background: bgGradient, color: theme.onSurface }}
          onClick={() => editMode && ctx.onSelect(activeScreen.id)}
        >
          {/* Optional Custom Background Image */}
          {ctx.media.backgroundImage && (
            <div
              className="phone-bg-image-layer"
              style={{
                backgroundImage: `url(${ctx.media.backgroundImage})`,
                opacity: ctx.media.backgroundOpacity,
                filter: ctx.media.backgroundBlur > 0 ? `blur(${ctx.media.backgroundBlur}px)` : undefined,
              }}
            />
          )}

          {/* Android Status Bar */}
          <div className="android-status-bar" style={{ color: theme.onSurfaceVariant }}>
            <span className="android-time">14:25</span>
            <div className="android-camera-dot" />
            <div className="android-status-icons">
              {simState === 'on' && <span className="vpn-chip">VPN</span>}
              <Wifi size={12} />
              <Battery size={14} />
            </div>
          </div>

          {/* Screen-specific Top Chrome */}
          {activeScreen.screenRole === 'simple' && (
            <div className="ws-simple-header">
              <img src={logoSrc} alt="WilyScout" className="ws-logo-img" />
              <div style={{ flex: 1, minWidth: 0 }}>
                {editMode && editingBrand ? (
                  <input
                    className="ws-inline-input"
                    autoFocus
                    defaultValue={layout.brandTitle}
                    onBlur={(e) => {
                      setEditingBrand(false);
                      if (e.target.value.trim()) onUpdateLayoutMeta({ brandTitle: e.target.value.trim() });
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
                    }}
                  />
                ) : (
                  <span
                    className={`ws-brand-text ${editMode ? 'ws-editable-text' : ''}`}
                    style={{ color: theme.onSurface }}
                    onDoubleClick={() => editMode && setEditingBrand(true)}
                    title={editMode ? 'Двойной клик — изменить название' : undefined}
                  >
                    {layout.brandTitle}
                  </span>
                )}
              </div>
              <button type="button" className="ws-icon-btn" style={{ color: theme.onSurfaceVariant }}>
                <HelpCircle size={19} />
              </button>
              <button type="button" className="ws-icon-btn" style={{ color: theme.onSurfaceVariant }}>
                <RefreshCw size={18} />
              </button>
            </div>
          )}

          {activeScreen.screenRole === 'route' && (
            <div className="ws-route-header">
              <button
                type="button"
                className="ws-icon-btn"
                style={{ color: theme.onSurface }}
                onClick={() => simpleScreen && onSelectScreen(simpleScreen.id)}
              >
                <ArrowLeft size={20} />
              </button>
              <span className="ws-brand-text" style={{ color: theme.onSurface, flex: 1 }}>
                {activeScreen.title}
              </span>
              <span
                className="ws-pill"
                style={{
                  background: simState === 'on' ? `${theme.ok}24` : `${theme.outline}26`,
                  color: simState === 'on' ? theme.ok : theme.onSurfaceVariant,
                }}
              >
                {simState === 'on' ? 'Подключено' : 'Выключено'}
              </span>
            </div>
          )}

          {isAdvanced && (
            <div
              className="ws-conn-status-bar"
              style={{
                background: theme.card,
                borderColor: theme.cardBorder,
              }}
              onClick={(e) => e.stopPropagation()}
            >
              {!theme.isClassic && (
                <img src={logoSrc} alt="" className="ws-conn-logo" />
              )}
              {editMode && editingStatus ? (
                <input
                  className="ws-inline-input"
                  autoFocus
                  defaultValue={simState === 'on' ? layout.statusBarOnTitle : layout.statusBarTitle}
                  onBlur={(e) => {
                    setEditingStatus(false);
                    const val = e.target.value.trim();
                    if (val) {
                      onUpdateLayoutMeta(
                        simState === 'on' ? { statusBarOnTitle: val } : { statusBarTitle: val }
                      );
                    }
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
                  }}
                />
              ) : (
                <span
                  className={`ws-conn-status-text ${editMode ? 'ws-editable-text' : ''}`}
                  style={{ color: simState === 'on' ? theme.ok : theme.onSurface }}
                  onDoubleClick={() => editMode && setEditingStatus(true)}
                  title={editMode ? 'Двойной клик — изменить текст статуса' : undefined}
                >
                  {simState === 'on'
                    ? layout.statusBarOnTitle
                    : simState === 'connecting'
                    ? '● Подключаюсь к точке…'
                    : simState === 'scanning'
                    ? '● Идёт подбор точек (45%)…'
                    : layout.statusBarTitle}
                </span>
              )}
            </div>
          )}

          {/* Main scrollable body */}
          <div
            className="phone-scroll-body"
            onDragOver={(e) => {
              if (editMode && draggingId) e.preventDefault();
            }}
            onDrop={(e) => {
              if (editMode && draggingId) {
                e.preventDefault();
                onDropOnScreenEnd(activeScreen.id);
              }
            }}
          >
            {(activeScreen.children || []).map((child) => (
              <PhoneNodeRenderer key={child.id} node={child} ctx={ctx} depth={0} />
            ))}

            {editMode && (
              <button
                type="button"
                className="ws-add-bottom-btn"
                style={{ borderColor: `${theme.outline}55`, color: theme.onSurfaceVariant }}
                onClick={(e) => {
                  e.stopPropagation();
                  ctx.onQuickAddChild(activeScreen.id);
                }}
              >
                <Plus size={14} /> Добавить элемент на экран «{activeScreen.title}»
              </button>
            )}
          </div>

          {/* Bottom Navigation Bar (Advanced mode) */}
          {isAdvanced && (
            <div
              className="ws-nav-bar"
              style={{
                background: theme.navBg,
                borderTopColor: `${theme.outline}2a`,
              }}
            >
              {tabScreens.map((tab) => {
                const active = tab.id === activeScreen.id;
                const isHoverDrop = hoverTabId === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    draggable={editMode}
                    className={`ws-nav-btn ${active ? 'is-active' : ''} ${isHoverDrop ? 'is-drop-tab' : ''}`}
                    style={{
                      color: active ? theme.accent : theme.onSurfaceVariant,
                      background: isHoverDrop
                        ? `${theme.accent}33`
                        : active
                        ? theme.accentSoft
                        : 'transparent',
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectScreen(tab.id);
                      if (editMode) ctx.onSelect(tab.id);
                    }}
                    onDragStart={(e) => {
                      if (!editMode) return;
                      e.stopPropagation();
                      e.dataTransfer.setData('text/plain', tab.id);
                      ctx.onDragStart(tab.id);
                    }}
                    onDragOver={(e) => {
                      if (!editMode || !draggingId || draggingId === tab.id) return;
                      e.preventDefault();
                      e.stopPropagation();
                      setHoverTabId(tab.id);
                    }}
                    onDragLeave={() => setHoverTabId(null)}
                    onDrop={(e) => {
                      if (!editMode || !draggingId || draggingId === tab.id) return;
                      e.preventDefault();
                      e.stopPropagation();
                      setHoverTabId(null);
                      const isDraggingTab = tabScreens.some((t) => t.id === draggingId);
                      onDropOnTab(tab.id, isDraggingTab ? 'before' : 'inside');
                    }}
                    title={
                      editMode
                        ? 'Клик — открыть вкладку. Перетащите сюда любой пункт меню, чтобы перенести его в эту вкладку, или перетащите вкладку, чтобы поменять порядок!'
                        : tab.title
                    }
                  >
                    <AppIcon
                      name={tab.icon}
                      customIcon={tab.customIcon}
                      size={16}
                      color={active ? theme.accent : theme.onSurfaceVariant}
                    />
                    <span className="ws-nav-label">{tab.title}</span>
                  </button>
                );
              })}

              {editMode && (
                <button
                  type="button"
                  className="ws-nav-add"
                  style={{ color: theme.onSurfaceVariant, borderColor: `${theme.outline}44` }}
                  title="Добавить новую вкладку"
                  onClick={(e) => {
                    e.stopPropagation();
                    onAddTab();
                  }}
                >
                  <Plus size={15} />
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
