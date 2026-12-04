import React from 'react';
import type { PhoneThemeVars } from '../model/themes';
import type { TunnelSimState } from '../model/types';

export function RouteMap({
  theme,
  simState,
}: {
  theme: PhoneThemeVars;
  simState: TunnelSimState;
}) {
  const on = simState === 'on';
  return (
    <div
      className="ws-route-map"
      style={{
        background: theme.mapBg,
        borderColor: theme.cardBorder,
      }}
    >
      <svg viewBox="0 0 320 200" width="100%" height="180" style={{ display: 'block' }}>
        {/* Stylized map grid roads */}
        <g stroke={theme.outline} strokeOpacity="0.16" strokeWidth="1" fill="none">
          <path d="M0,40 Q80,30 160,55 T320,45" />
          <path d="M0,110 Q90,95 190,125 T320,105" />
          <path d="M0,165 Q110,150 220,175 T320,160" />
          <path d="M65,0 Q80,90 55,200" />
          <path d="M165,0 Q150,100 180,200" />
          <path d="M255,0 Q270,110 245,200" />
        </g>

        {/* Connection arcs */}
        <path
          d="M 48 152 Q 95 92 132 108"
          fill="none"
          stroke={on ? theme.accent : theme.outline}
          strokeWidth="2.5"
          strokeDasharray={on ? '0' : '5 4'}
        />
        <path
          d="M 132 108 Q 182 55 218 76"
          fill="none"
          stroke={on ? theme.accent : theme.outline}
          strokeWidth="2.5"
          strokeDasharray={on ? '0' : '5 4'}
        />
        <path
          d="M 218 76 Q 252 40 278 46"
          fill="none"
          stroke={theme.blue}
          strokeWidth="2"
          strokeDasharray="4 4"
          strokeOpacity="0.7"
        />

        {/* Nodes */}
        {[
          { x: 48, y: 152, label: 'Вы · Wi-Fi', color: theme.onSurface, active: true },
          { x: 132, y: 108, label: 'Вход · WARP', color: on ? theme.accent : theme.outline, active: on },
          { x: 218, y: 76, label: 'Выход · DE', color: on ? theme.ok : theme.outline, active: on },
          { x: 278, y: 46, label: '2-й · NL', color: theme.blue, active: false },
        ].map((n) => (
          <g key={n.label}>
            {n.active && (
              <circle cx={n.x} cy={n.y} r="13" fill={n.color} fillOpacity="0.18" />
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
