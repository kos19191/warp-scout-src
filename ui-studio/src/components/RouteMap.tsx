import React from 'react';
import type { PhoneThemeVars } from '../model/themes';
import type { AnimationConfig, TunnelSimState } from '../model/types';

export function RouteMap({
  theme,
  animations,
  simState,
}: {
  theme: PhoneThemeVars;
  animations: AnimationConfig;
  simState: TunnelSimState;
}) {
  const on = simState === 'on';
  const busy = simState === 'connecting' || simState === 'scanning';
  const live = on || busy;
  const accent = animations.accentOverride || theme.accent;
  const partner = animations.partnerOverride || theme.partner;
  const spd = Math.max(0.3, Math.min(3, animations.speed || 1));
  const animMode = animations.routeMap;

  const pulseDur = `${((busy ? 1.3 : 2.5) / spd).toFixed(2)}s`;

  return (
    <div
      className="ws-route-map"
      style={{
        background: theme.mapBg,
        borderColor: theme.cardBorder,
      }}
    >
      <svg viewBox="0 0 320 200" width="100%" height="186" style={{ display: 'block' }}>
        <defs>
          <filter id="wsRouteGlow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        <g fill={theme.outline} fillOpacity="0.08">
          <rect x="16" y="18" width="42" height="24" rx="4" />
          <rect x="78" y="14" width="54" height="28" rx="4" />
          <rect x="150" y="18" width="46" height="24" rx="4" />
          <rect x="214" y="14" width="52" height="28" rx="4" />
          <rect x="18" y="64" width="46" height="36" rx="4" />
          <rect x="84" y="62" width="44" height="32" rx="4" />
          <rect x="148" y="68" width="48" height="30" rx="4" />
          <rect x="218" y="66" width="58" height="32" rx="4" />
          <rect x="22" y="122" width="50" height="34" rx="4" />
          <rect x="92" y="124" width="54" height="36" rx="4" />
          <rect x="172" y="126" width="52" height="32" rx="4" />
          <rect x="244" y="122" width="54" height="38" rx="4" />
        </g>

        <g stroke={theme.outline} strokeOpacity="0.2" strokeWidth="1.1" fill="none">
          <path d="M0,48 Q80,40 160,56 T320,48" />
          <path d="M0,110 Q90,98 190,120 T320,108" />
          <path d="M0,168 Q110,156 220,174 T320,162" />
          <path d="M68,0 Q76,90 60,200" />
          <path d="M142,0 Q138,100 156,200" />
          <path d="M236,0 Q246,110 230,200" />
        </g>

        <path
          d="M 48 152 Q 95 92 132 108 Q 182 55 218 76"
          fill="none"
          stroke={live ? accent : theme.outline}
          strokeWidth={live ? '3' : '2'}
          strokeOpacity={live ? '0.92' : '0.45'}
          strokeDasharray={animMode === 'dashed' || !on ? '6 5' : '0'}
          filter={live ? 'url(#wsRouteGlow)' : undefined}
          className={live && animMode !== 'static' && (animMode === 'dashed' || busy) ? 'ws-route-dash-anim' : ''}
        />

        {live && animMode === 'pulses' && (
          <>
            <circle r="4.4" fill={partner} filter="url(#wsRouteGlow)">
              <animateMotion dur={pulseDur} repeatCount="indefinite" path="M 48 152 Q 95 92 132 108 Q 182 55 218 76" />
            </circle>
            <circle r="2.2" fill="#FFFFFF">
              <animateMotion dur={pulseDur} repeatCount="indefinite" path="M 48 152 Q 95 92 132 108 Q 182 55 218 76" />
            </circle>
          </>
        )}

        <path
          d="M 218 76 Q 252 40 278 46"
          fill="none"
          stroke={theme.blue}
          strokeWidth="2.2"
          strokeDasharray="4 4"
          strokeOpacity="0.78"
          className={on && animMode !== 'static' ? 'ws-route-dash-anim' : ''}
        />

        {[
          { x: 48, y: 152, label: 'Вы · Wi-Fi', color: theme.onSurface, active: true },
          { x: 132, y: 108, label: 'Вход · WARP', color: live ? accent : theme.outline, active: live },
          { x: 218, y: 76, label: 'Выход · DE', color: on ? theme.ok : theme.outline, active: on },
          { x: 278, y: 46, label: '2-й · NL', color: theme.blue, active: false },
        ].map((n) => (
          <g key={n.label}>
            {n.active && animMode !== 'static' && (
              <circle cx={n.x} cy={n.y} r="13" fill={n.color} fillOpacity="0.18">
                <animate attributeName="r" values="9;16;9" dur={`${(2.2 / spd).toFixed(2)}s`} repeatCount="indefinite" />
                <animate attributeName="fill-opacity" values="0.28;0.06;0.28" dur={`${(2.2 / spd).toFixed(2)}s`} repeatCount="indefinite" />
              </circle>
            )}
            <circle cx={n.x} cy={n.y} r="6" fill={n.color} stroke={theme.mapBg} strokeWidth="2" />
            <text
              x={n.x}
              y={n.y + 19}
              textAnchor="middle"
              fontSize="9.5"
              fontWeight="600"
              fill={theme.onSurface}
            >
              {n.label}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}
