import React, { useEffect, useState } from 'react';
import { Power } from 'lucide-react';
import type { PhoneThemeVars } from '../model/themes';
import type { TunnelSimState } from '../model/types';

interface PowerOrbProps {
  compact?: boolean;
  theme: PhoneThemeVars;
  simState: TunnelSimState;
  labelOff: string;
  onToggleSim: () => void;
  editMode: boolean;
  onInlineEdit?: (val: string) => void;
}

export function PowerOrb({
  compact = false,
  theme,
  simState,
  labelOff,
  onToggleSim,
  editMode,
}: PowerOrbProps) {
  const [seconds, setSeconds] = useState(865);

  useEffect(() => {
    if (simState !== 'on') return;
    const t = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, [simState]);

  const formatTime = (s: number) => {
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    return `${h}:${m}:${sec}`;
  };

  // Classic design on Advanced home shows the shield logo
  if (compact && theme.isClassic) {
    return (
      <div className="ws-classic-shield-wrap" onClick={editMode ? undefined : onToggleSim}>
        <img src={`${import.meta.env.BASE_URL}assets/ic_fox_shield.png`} alt="WilyScout" className="ws-classic-shield" />
        <div className="ws-classic-state" style={{ color: simState === 'on' ? theme.ok : theme.onSurfaceVariant }}>
          {simState === 'on'
            ? 'Подключено · ' + formatTime(seconds)
            : simState === 'connecting'
            ? 'Подключаю…'
            : simState === 'scanning'
            ? 'Подбор точек… 47%'
            : labelOff}
        </div>
      </div>
    );
  }

  const size = compact ? 168 : 210;
  const active = simState === 'on';
  const busy = simState === 'connecting' || simState === 'scanning';

  const ringColor = active
    ? theme.accent
    : busy
    ? theme.warn
    : theme.ringOff;

  const stateLabel =
    simState === 'on'
      ? 'Подключено'
      : simState === 'connecting'
      ? 'Подключаю…'
      : simState === 'scanning'
      ? 'Подбор точек…'
      : labelOff;

  return (
    <div className="ws-orb-outer" style={{ padding: compact ? '4px 0' : '12px 0' }}>
      <button
        type="button"
        className={`ws-orb-btn ${active ? 'is-on' : ''} ${busy ? 'is-busy' : ''}`}
        onClick={(e) => {
          if (!editMode) {
            e.stopPropagation();
            onToggleSim();
          }
        }}
        style={{
          width: size,
          height: size,
          background: `radial-gradient(circle at 50% 35%, ${theme.discA}, ${theme.discB})`,
          boxShadow: active
            ? `0 0 0 3px ${ringColor}, 0 0 32px ${theme.accent}66, inset 0 0 18px ${theme.accent}33`
            : busy
            ? `0 0 0 3px ${ringColor}, 0 0 24px ${theme.warn}55`
            : `0 0 0 2.5px ${ringColor}, 0 8px 24px rgba(0,0,0,0.22)`,
          color: theme.onSurface,
        }}
        title={editMode ? 'Кнопка-кольцо питания (переключитесь в Превью для клика)' : 'Нажмите, чтобы переключить состояние туннеля'}
      >
        <span
          className="ws-orb-inner-ring"
          style={{
            borderColor: active ? `${theme.accent}88` : `${theme.outline}33`,
          }}
        />
        <Power
          size={compact ? 34 : 42}
          strokeWidth={2.2}
          color={active ? theme.accent : busy ? theme.warn : theme.onSurfaceVariant}
        />
        <span className="ws-orb-state" style={{ color: theme.onSurface }}>
          {stateLabel}
        </span>
        {active && (
          <>
            <span className="ws-orb-timer" style={{ color: theme.onSurfaceVariant }}>
              {formatTime(seconds)}
            </span>
            {!compact && (
              <span className="ws-orb-rate" style={{ color: theme.onSurfaceVariant }}>
                ↓ 38,4 Мбит/с · ↑ 4,2 Мбит/с
              </span>
            )}
          </>
        )}
        {simState === 'scanning' && (
          <span className="ws-orb-timer" style={{ color: theme.warn }}>
            проверено 54 из 120
          </span>
        )}
      </button>
    </div>
  );
}
