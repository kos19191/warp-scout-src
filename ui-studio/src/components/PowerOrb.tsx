import React, { useEffect, useRef, useState } from 'react';
import { Power } from 'lucide-react';
import type { PhoneThemeVars } from '../model/themes';
import type { DesignKind, ThemeMode, TunnelSimState } from '../model/types';

interface PowerOrbProps {
  compact?: boolean;
  design: DesignKind;
  themeMode: ThemeMode;
  theme: PhoneThemeVars;
  simState: TunnelSimState;
  labelOff: string;
  onToggleSim: () => void;
  editMode: boolean;
}

const TAU = Math.PI * 2;
const FLASH_MS = 1500;
const easeOut = (x: number) => 1 - Math.pow(1 - Math.max(0, Math.min(1, x)), 3);

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace('#', '').trim();
  if (clean.length === 3) {
    return [
      parseInt(clean[0] + clean[0], 16),
      parseInt(clean[1] + clean[1], 16),
      parseInt(clean[2] + clean[2], 16),
    ];
  }
  const n = parseInt(clean.slice(0, 6), 16);
  if (Number.isNaN(n)) return [255, 138, 31];
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function rgba(hex: string, alpha: number): string {
  const [r, g, b] = hexToRgb(hex);
  return `rgba(${r},${g},${b},${Math.max(0, Math.min(1, alpha)).toFixed(3)})`;
}

// Precomputed circuit traces matching PremiumOrb.kt (64 radial traces with bends)
interface CircuitTrace {
  a: number;
  a2: number;
  rmK: number;
  reK: number;
  layer: number;
  hasChip: boolean;
}

const CIRCUIT_TRACES: CircuitTrace[] = Array.from({ length: 64 }, (_, i) => {
  const seed = (i * 2654435761) >>> 0;
  const rnd = (shift: number) => (((seed >> shift) ^ (seed * (shift + 3))) & 0xffff) / 0xffff;
  const a = (i / 64) * TAU;
  const bend = (rnd(4) - 0.5) * 0.14;
  return {
    a,
    a2: a + bend,
    rmK: 0.35 + rnd(8) * 0.35,
    reK: 0.72 + rnd(12) * 0.25,
    layer: i % 3,
    hasChip: i % 5 === 0,
  };
});

function drawShieldPath(ctx: CanvasRenderingContext2D, cx: number, cy: number, r: number) {
  const w = r * 0.62;
  const h = r * 0.72;
  ctx.beginPath();
  ctx.moveTo(cx, cy - h * 0.52);
  ctx.lineTo(cx + w * 0.52, cy - h * 0.32);
  ctx.quadraticCurveTo(cx + w * 0.52, cy + h * 0.22, cx, cy + h * 0.54);
  ctx.quadraticCurveTo(cx - w * 0.52, cy + h * 0.22, cx - w * 0.52, cy - h * 0.32);
  ctx.closePath();
}

function drawGlowDot(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  r: number,
  glowHex: string,
  coreHex: string
) {
  ctx.fillStyle = rgba(glowHex, 0.3);
  ctx.beginPath();
  ctx.arc(x, y, r * 2.3, 0, TAU);
  ctx.fill();

  ctx.fillStyle = rgba(glowHex, 0.6);
  ctx.beginPath();
  ctx.arc(x, y, r * 1.45, 0, TAU);
  ctx.fill();

  ctx.fillStyle = coreHex;
  ctx.beginPath();
  ctx.arc(x, y, r, 0, TAU);
  ctx.fill();
}

function drawArcWithTrail(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  r: number,
  headRad: number,
  tailRad: number,
  width: number,
  colorHex: string,
  maxAlpha: number
) {
  const steps = 22;
  ctx.lineCap = 'round';
  for (let i = 0; i < steps; i++) {
    const f0 = i / steps;
    const f1 = (i + 1) / steps;
    const a0 = headRad - tailRad * (1 - f0);
    const a1 = headRad - tailRad * (1 - f1);
    ctx.strokeStyle = rgba(colorHex, maxAlpha * f1 * f1);
    ctx.lineWidth = width * (0.45 + 0.55 * f1);
    ctx.beginPath();
    ctx.arc(cx, cy, r, a0, a1);
    ctx.stroke();
  }
}

export function PowerOrb({
  compact = false,
  design,
  themeMode,
  theme,
  simState,
  labelOff,
  onToggleSim,
  editMode,
}: PowerOrbProps) {
  const [seconds, setSeconds] = useState(865);
  const [scanPct, setScanPct] = useState(0.45);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const prevStateRef = useRef<TunnelSimState>(simState);
  const flashStartRef = useRef<number>(0);

  // Trigger connection flash whenever transitioning to 'on' (matching PowerOrbView.kt!)
  useEffect(() => {
    if (simState === 'on' && prevStateRef.current !== 'on') {
      flashStartRef.current = performance.now();
    } else if (simState !== 'on') {
      flashStartRef.current = 0;
    }
    prevStateRef.current = simState;
  }, [simState]);

  // Also trigger flash when switching designs while ON so user immediately sees each design's flash!
  useEffect(() => {
    if (simState === 'on') {
      flashStartRef.current = performance.now();
    }
  }, [design, simState]);

  useEffect(() => {
    if (simState !== 'on') return;
    const t = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, [simState]);

  // Smooth simulated scan progress 0..1 when in 'scanning' state
  useEffect(() => {
    if (simState !== 'scanning') return;
    let p = 0.08;
    setScanPct(p);
    const t = setInterval(() => {
      p += 0.015;
      if (p > 0.98) p = 0.06;
      setScanPct(p);
    }, 120);
    return () => clearInterval(t);
  }, [simState]);

  const size = compact ? 186 : 236;
  const dark = themeMode === 'dark';

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);

    let raf = 0;
    let running = true;

    const render = (now: number) => {
      if (!running) return;
      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, size, size);

      const cx = size / 2;
      const cy = size / 2;
      const outer = size / 2;
      const u = size / 318;
      const t = (now % 3_600_000) / 1000;
      const flashElapsed = flashStartRef.current > 0 ? now - flashStartRef.current : FLASH_MS + 1;
      const flashK = Math.min(1, Math.max(0, flashElapsed / FLASH_MS));
      const flashing = simState === 'on' && flashK < 1;

      const scanning = simState === 'scanning';
      const connecting = simState === 'connecting';
      const on = simState === 'on';
      const progress = scanning ? ((t * 0.16) % 0.94) + 0.04 : -1;

      if (design === 'premium') {
        const r0 = outer * 0.79;
        const r1 = outer * 0.725;
        const acc = theme.accent;
        const accDeep = theme.accentDeep;
        const accLight = theme.partner;
        const core = dark ? '#FFF1E0' : '#FFFFFF';

        // 1. Ambient glow halo
        let haloAlpha = on ? 0.36 : connecting ? 0.22 + 0.08 * Math.sin(t * 3.2) : scanning ? 0.26 : 0;
        if (flashing) haloAlpha += 0.35 * (1 - easeOut(flashK));
        if (haloAlpha > 0) {
          const g = ctx.createRadialGradient(cx, cy, r1 * 0.85, cx, cy, outer);
          g.addColorStop(0, rgba(acc, haloAlpha));
          g.addColorStop(0.55, rgba(acc, haloAlpha * 0.35));
          g.addColorStop(1, rgba(acc, 0));
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(cx, cy, outer, 0, TAU);
          ctx.fill();
        }

        // 2. Circuit & Radar (Scanning animation from PremiumOrb.kt!)
        if (scanning) {
          const k = dark ? 1 : 0.85;
          // Rotating radar sweep
          const radarAngle = ((t * TAU) / 2.4) % TAU;
          for (let s = 0; s < 24; s++) {
            const frac = s / 24;
            const a0 = radarAngle - (1 - frac) * 1.1;
            const a1 = radarAngle - (1 - (s + 1) / 24) * 1.1;
            ctx.strokeStyle = rgba(acc, 0.22 * frac * frac * k);
            ctx.lineWidth = outer - (r0 + 3 * u);
            ctx.beginPath();
            ctx.arc(cx, cy, (outer + r0 + 3 * u) / 2, a0, a1);
            ctx.stroke();
          }

          // Rotating circuit traces (26s per rev)
          ctx.save();
          ctx.translate(cx, cy);
          ctx.rotate(((t * TAU) / 26) % TAU);
          const traceBase = r0 + 4 * u;
          const traceSpan = outer - traceBase - 3 * u;
          const layerAlphas = [0.22, 0.36, 0.5];
          for (const tr of CIRCUIT_TRACES) {
            const rm = traceBase + traceSpan * tr.rmK;
            const re = traceBase + traceSpan * tr.reK;
            ctx.strokeStyle = rgba(acc, layerAlphas[tr.layer] * k);
            ctx.lineWidth = (tr.layer === 2 ? 1.5 : 1) * u;
            ctx.beginPath();
            ctx.moveTo(traceBase * Math.cos(tr.a), traceBase * Math.sin(tr.a));
            ctx.lineTo(rm * Math.cos(tr.a), rm * Math.sin(tr.a));
            ctx.lineTo(rm * Math.cos(tr.a2), rm * Math.sin(tr.a2));
            ctx.lineTo(re * Math.cos(tr.a2), re * Math.sin(tr.a2));
            ctx.stroke();

            // Trace end node
            ctx.fillStyle = rgba(acc, 0.62 * k);
            ctx.beginPath();
            ctx.arc(re * Math.cos(tr.a2), re * Math.sin(tr.a2), 1.6 * u, 0, TAU);
            ctx.fill();

            if (tr.hasChip) {
              ctx.fillStyle = rgba(accLight, 0.45 * k);
              ctx.fillRect(rm * Math.cos(tr.a) - 2 * u, rm * Math.sin(tr.a) - 2 * u, 4 * u, 4 * u);
            }
          }

          // 9 running data pulses along traces!
          for (let i = 0; i < 9; i++) {
            const cyc = t * 0.75 + i / 9;
            const idx = (Math.floor(cyc) * 11 + i * 17) % CIRCUIT_TRACES.length;
            const q = cyc - Math.floor(cyc);
            const tr = CIRCUIT_TRACES[idx];
            const rm = traceBase + traceSpan * tr.rmK;
            const re = traceBase + traceSpan * tr.reK;
            const rPos = traceBase + (re - traceBase) * q;
            const ang = q < 0.5 ? tr.a : tr.a2;
            const px = rPos * Math.cos(ang);
            const py = rPos * Math.sin(ang);
            const fade = 1 - q;
            ctx.fillStyle = rgba(acc, 0.38 * fade);
            ctx.beginPath();
            ctx.arc(px, py, 4.5 * u, 0, TAU);
            ctx.fill();
            ctx.fillStyle = rgba(dark ? core : accLight, 0.95 * fade);
            ctx.beginPath();
            ctx.arc(px, py, 2 * u, 0, TAU);
            ctx.fill();
          }
          ctx.restore();
        }

        // 3. Center disc
        const discGrad = ctx.createLinearGradient(cx, cy - r1, cx, cy + r1);
        discGrad.addColorStop(0, theme.discA);
        discGrad.addColorStop(1, theme.discB);
        ctx.fillStyle = discGrad;
        ctx.beginPath();
        ctx.arc(cx, cy, r1, 0, TAU);
        ctx.fill();

        // 4. Shield watermark + Connection Flash!
        let sa = scanning ? 0.08 : on ? 0.16 : connecting ? 0.11 : 0.06;
        if (!dark) sa *= 1.25;
        let sw = 1.6 * u;
        let shieldGlow = 0;
        if (flashing) {
          const f = flashK < 0.2 ? easeOut(flashK / 0.2) : 1 - easeOut((flashK - 0.2) / 0.8);
          sa += (0.95 - sa) * f;
          sw = (1.6 + 1.6 * f) * u;
          shieldGlow = f;
        }
        if (on || flashing) {
          drawShieldPath(ctx, cx, cy, r1);
          ctx.fillStyle = rgba(acc, (dark ? 0.07 : 0.05) + (flashing ? 0.14 * (1 - flashK) : 0));
          ctx.fill();
        }
        if (shieldGlow > 0) {
          drawShieldPath(ctx, cx, cy, r1);
          ctx.strokeStyle = rgba(acc, 0.22 * shieldGlow);
          ctx.lineWidth = 11 * u * shieldGlow + sw;
          ctx.stroke();
          ctx.strokeStyle = rgba(acc, 0.4 * shieldGlow);
          ctx.lineWidth = 5 * u * shieldGlow + sw;
          ctx.stroke();
        }
        drawShieldPath(ctx, cx, cy, r1);
        ctx.strokeStyle = rgba(accLight, sa);
        ctx.lineWidth = sw;
        ctx.stroke();

        // 5. Ring by state
        if (scanning) {
          // 96-tick scale
          const lit = Math.floor(progress * 96);
          for (let i = 0; i < 96; i++) {
            const ang = -Math.PI / 2 + (i / 96) * TAU;
            const rIn = r0 - 7 * u;
            const rOut = r0 - 3 * u;
            ctx.strokeStyle = i < lit ? rgba(accLight, 0.85) : rgba(acc, 0.22);
            ctx.lineWidth = 1.1 * u;
            ctx.beginPath();
            ctx.moveTo(cx + rIn * Math.cos(ang), cy + rIn * Math.sin(ang));
            ctx.lineTo(cx + rOut * Math.cos(ang), cy + rOut * Math.sin(ang));
            ctx.stroke();
          }
          // Base track + progress neon arc
          ctx.strokeStyle = rgba(acc, 0.18);
          ctx.lineWidth = 4 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          const endAng = -Math.PI / 2 + progress * TAU;
          ctx.lineCap = 'round';
          ctx.strokeStyle = rgba(acc, dark ? 0.26 : 0.16);
          ctx.lineWidth = 10 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          ctx.strokeStyle = acc;
          ctx.lineWidth = 5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          drawGlowDot(ctx, cx + r0 * Math.cos(endAng), cy + r0 * Math.sin(endAng), 4.6 * u, acc, core);
        } else if (connecting) {
          ctx.strokeStyle = rgba(acc, 0.2);
          ctx.lineWidth = 4 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          const head = -Math.PI / 2 + ((t * TAU) / 1.25) % TAU;
          const tail = (126 * Math.PI) / 180;
          drawArcWithTrail(ctx, cx, cy, r0, head, tail, 11 * u, acc, dark ? 0.28 : 0.18);
          drawArcWithTrail(ctx, cx, cy, r0, head, tail, 5.2 * u, accLight, 0.95);
          drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 4.2 * u, acc, core);
        } else if (on) {
          // Layered neon ring
          ctx.strokeStyle = rgba(acc, dark ? 0.14 : 0.08);
          ctx.lineWidth = 14 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          ctx.strokeStyle = rgba(acc, dark ? 0.32 : 0.2);
          ctx.lineWidth = 8.5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          const ng = ctx.createLinearGradient(cx - r0, cy - r0, cx + r0, cy + r0);
          ng.addColorStop(0, accDeep);
          ng.addColorStop(0.5, accLight);
          ng.addColorStop(1, acc);
          ctx.strokeStyle = ng;
          ctx.lineWidth = 4.8 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          ctx.strokeStyle = rgba(accLight, dark ? 0.65 : 0.8);
          ctx.lineWidth = 1.1 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0 - 0.5, 0, TAU);
          ctx.stroke();
        } else {
          ctx.strokeStyle = theme.ringOff;
          ctx.lineWidth = 3 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();
        }

        // 6. Expanding shockwave ring on connection flash
        if (flashing) {
          const e = easeOut(flashK);
          const rr = r0 + (outer - r0 - 2 * u) * e;
          ctx.strokeStyle = rgba(acc, 0.22 * (1 - e));
          ctx.lineWidth = (3 * (1 - e) + 6) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, rr, 0, TAU);
          ctx.stroke();

          ctx.strokeStyle = rgba(accLight, 0.78 * (1 - e));
          ctx.lineWidth = (3 * (1 - e) + 0.6) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, rr, 0, TAU);
          ctx.stroke();
        }
      } else if (design === 'soft') {
        // SoftOrbPainter (Нежный)
        const r0 = outer * 0.75;
        const r1 = outer * 0.69;
        const lw = 10.5 * u;
        const light = theme.accent;
        const partner = theme.partner;

        // 1. Soft breathing halo
        let halo = scanning ? 0.24 : on ? 0.42 : connecting ? 0.22 + 0.1 * Math.sin(t * 2.6) : 0;
        if (flashing) halo += 0.35 * (1 - easeOut(flashK));
        if (dark) halo *= 0.7;
        if (halo > 0) {
          const g = ctx.createRadialGradient(cx, cy, r1 * 0.7, cx, cy, outer);
          g.addColorStop(0, rgba(light, halo));
          g.addColorStop(0.6, rgba(partner, halo * 0.4));
          g.addColorStop(1, rgba(light, 0));
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(cx, cy, outer, 0, TAU);
          ctx.fill();
        }

        // 2. Expanding soft ripples while connecting
        if (connecting) {
          for (let i = 0; i < 2; i++) {
            const q = (t / 1.8 + i / 2) % 1;
            ctx.strokeStyle = rgba(light, (dark ? 0.45 : 0.6) * (1 - q));
            ctx.lineWidth = (6 - 5 * q) * u;
            ctx.beginPath();
            ctx.arc(cx, cy, r0 + (outer - r0 - 3 * u) * easeOut(q), 0, TAU);
            ctx.stroke();
          }
        }

        // 3. Soft button disc + top glossy highlight
        const dg = ctx.createRadialGradient(cx - r1 * 0.25, cy - r1 * 0.35, 2, cx, cy, r1 * 1.25);
        dg.addColorStop(0, theme.discA);
        dg.addColorStop(1, theme.discB);
        ctx.fillStyle = dg;
        ctx.beginPath();
        ctx.arc(cx, cy, r1, 0, TAU);
        ctx.fill();

        const sg = ctx.createLinearGradient(cx, cy - r1, cx, cy);
        sg.addColorStop(0, dark ? 'rgba(255,255,255,0.08)' : 'rgba(255,255,255,0.85)');
        sg.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = sg;
        ctx.beginPath();
        ctx.ellipse(cx, cy - r1 * 0.38, r1 * 0.72, r1 * 0.48, 0, 0, TAU);
        ctx.fill();

        // 4. Ring track + active animation
        ctx.strokeStyle = theme.ringOff;
        ctx.lineWidth = lw;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, 0, TAU);
        ctx.stroke();

        if (scanning) {
          const endAng = -Math.PI / 2 + progress * TAU;
          ctx.lineCap = 'round';
          ctx.strokeStyle = rgba(light, 0.28);
          ctx.lineWidth = lw + 7 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          ctx.strokeStyle = light;
          ctx.lineWidth = lw;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          // 3 orbiting pastel dots
          for (let i = 0; i < 3; i++) {
            const ang = (t * 1.4 + (i * TAU) / 3) % TAU;
            const orbitR = r0 + 17 * u;
            drawGlowDot(
              ctx,
              cx + orbitR * Math.cos(ang),
              cy + orbitR * Math.sin(ang),
              4.2 * u,
              i === 1 ? partner : light,
              '#FFFFFF'
            );
          }
        } else if (connecting) {
          const head = -Math.PI / 2 + ((t * TAU) / 1.55) % TAU;
          drawArcWithTrail(ctx, cx, cy, r0, head, 1.85, lw, light, 0.92);
          drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 4.5 * u, partner, '#FFFFFF');
        } else if (on) {
          const rg = ctx.createLinearGradient(cx - r0, cy - r0, cx + r0, cy + r0);
          rg.addColorStop(0, light);
          rg.addColorStop(0.55, partner);
          rg.addColorStop(1, light);
          ctx.strokeStyle = rg;
          ctx.lineWidth = lw;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();
        }

        // 5. Blooming 10 petals on connection flash!
        if (flashing) {
          const e = easeOut(flashK);
          for (let i = 0; i < 10; i++) {
            const ang = (i * TAU) / 10 + e * 0.5;
            const rr = r0 + (8 + 26 * e) * u;
            ctx.save();
            ctx.translate(cx + rr * Math.cos(ang), cy + rr * Math.sin(ang));
            ctx.rotate(ang);
            ctx.fillStyle = rgba(i % 2 === 1 ? partner : light, 0.88 * (1 - e));
            ctx.beginPath();
            ctx.ellipse(0, 0, (9 - 3 * e) * u, (4.5 - 1.5 * e) * u, 0, 0, TAU);
            ctx.fill();
            ctx.restore();
          }
        }
      } else if (design === 'glass') {
        // GlassOrbPainter (Стекло)
        const r0 = outer * 0.77;
        const r1 = outer * 0.71;
        const a = theme.accent;
        const b = theme.partner;

        // 1. Dual neon glow
        if (on || connecting || scanning) {
          const g = ctx.createRadialGradient(cx, cy, r1 * 0.6, cx, cy, outer);
          g.addColorStop(0, rgba(a, on ? 0.3 : 0.2));
          g.addColorStop(0.55, rgba(b, on ? 0.2 : 0.14));
          g.addColorStop(1, rgba(a, 0));
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(cx, cy, outer, 0, TAU);
          ctx.fill();
        }

        // 2. Counter-rotating dashed tech rings during scanning!
        if (scanning) {
          ctx.save();
          ctx.translate(cx, cy);
          ctx.rotate(-((t * TAU) / 9) % TAU);
          ctx.setLineDash([4 * u, 6 * u]);
          ctx.strokeStyle = rgba(b, 0.65);
          ctx.lineWidth = 2 * u;
          ctx.beginPath();
          ctx.arc(0, 0, r0 + 13 * u, 0, TAU);
          ctx.stroke();

          ctx.rotate(((t * TAU) / 4.5) % TAU);
          ctx.setLineDash([16 * u, 10 * u]);
          ctx.strokeStyle = rgba(a, 0.55);
          ctx.lineWidth = 1.3 * u;
          ctx.beginPath();
          ctx.arc(0, 0, r0 + 23 * u, 0, TAU);
          ctx.stroke();
          ctx.setLineDash([]);
          ctx.restore();
        }

        // 3. Glass disc + tilted specular highlight + rim
        const dg = ctx.createLinearGradient(cx, cy - r1, cx, cy + r1);
        dg.addColorStop(0, theme.discA);
        dg.addColorStop(1, theme.discB);
        ctx.fillStyle = dg;
        ctx.beginPath();
        ctx.arc(cx, cy, r1, 0, TAU);
        ctx.fill();

        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, r1, 0, TAU);
        ctx.clip();
        ctx.translate(cx - r1 * 0.12, cy - r1 * 0.52);
        ctx.rotate(-0.25);
        const shine = ctx.createLinearGradient(0, -r1 * 0.44, 0, r1 * 0.44);
        shine.addColorStop(0, dark ? 'rgba(255,255,255,0.22)' : 'rgba(255,255,255,0.78)');
        shine.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = shine;
        ctx.beginPath();
        ctx.ellipse(0, 0, r1 * 0.78, r1 * 0.44, 0, 0, TAU);
        ctx.fill();
        ctx.restore();

        ctx.strokeStyle = dark ? 'rgba(255,255,255,0.26)' : 'rgba(255,255,255,0.85)';
        ctx.lineWidth = 1.3 * u;
        ctx.beginPath();
        ctx.arc(cx, cy, r1 - 0.6 * u, 0, TAU);
        ctx.stroke();

        // 4. Ring
        ctx.strokeStyle = theme.ringOff;
        ctx.lineWidth = 3 * u;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, 0, TAU);
        ctx.stroke();

        if (scanning) {
          const endAng = -Math.PI / 2 + progress * TAU;
          ctx.lineCap = 'round';
          ctx.strokeStyle = rgba(a, dark ? 0.3 : 0.2);
          ctx.lineWidth = 12 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          const g = ctx.createLinearGradient(cx - r0, cy - r0, cx + r0, cy + r0);
          g.addColorStop(0, a);
          g.addColorStop(1, b);
          ctx.strokeStyle = g;
          ctx.lineWidth = 5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();

          drawGlowDot(ctx, cx + r0 * Math.cos(endAng), cy + r0 * Math.sin(endAng), 4.2 * u, b, '#FFFFFF');
        } else if (connecting) {
          // Two dual-neon comets 180 deg apart!
          const tail = (99 * Math.PI) / 180;
          for (let c = 0; c < 2; c++) {
            const col = c === 1 ? b : a;
            const head = -Math.PI / 2 + ((t * TAU) / 1.4) % TAU + c * Math.PI;
            drawArcWithTrail(ctx, cx, cy, r0, head, tail, 10 * u, col, dark ? 0.32 : 0.22);
            drawArcWithTrail(ctx, cx, cy, r0, head, tail, 4.4 * u, col, 0.96);
            drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 3.6 * u, col, '#FFFFFF');
          }
        } else if (on) {
          // Dual-neon ring + white flash glint!
          ctx.strokeStyle = rgba(a, dark ? 0.32 : 0.22);
          ctx.lineWidth = 9.5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, Math.PI / 2);
          ctx.stroke();

          ctx.strokeStyle = rgba(b, dark ? 0.32 : 0.22);
          ctx.lineWidth = 9.5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, Math.PI / 2, (Math.PI * 3) / 2);
          ctx.stroke();

          const ng = ctx.createLinearGradient(cx - r0, cy, cx + r0, cy);
          ng.addColorStop(0, b);
          ng.addColorStop(1, a);
          ctx.strokeStyle = ng;
          ctx.lineWidth = 5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          if (flashing) {
            const head = -Math.PI / 2 + easeOut(flashK) * TAU;
            drawArcWithTrail(ctx, cx, cy, r0, head, 0.9, 6 * u, '#FFFFFF', 0.92 * (1 - flashK));
          }
        } else {
          const ng = ctx.createLinearGradient(cx - r0, cy, cx + r0, cy);
          ng.addColorStop(0, rgba(b, 0.32));
          ng.addColorStop(1, rgba(a, 0.32));
          ctx.strokeStyle = ng;
          ctx.lineWidth = 2 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();
        }

        // 5. Wave flash
        if (flashing) {
          const e = easeOut(flashK);
          const rr = r0 + (outer - r0 - 2 * u) * e;
          ctx.strokeStyle = rgba(b, 0.78 * (1 - e));
          ctx.lineWidth = (2.6 * (1 - e) + 0.6) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, rr, 0, TAU);
          ctx.stroke();
        }
      } else {
        // Classic PowerOrbView
        const r0 = outer * 0.76;
        const accent = on ? theme.accent : connecting || scanning ? theme.warn : theme.ringOff;
        if (on || connecting || scanning) {
          const g = ctx.createRadialGradient(cx, cy, r0 * 0.9, cx, cy, outer);
          g.addColorStop(0, rgba(accent, on ? 0.34 : 0.2));
          g.addColorStop(1, rgba(accent, 0));
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(cx, cy, outer, 0, TAU);
          ctx.fill();
        }
        const dg = ctx.createLinearGradient(cx, cy - r0, cx, cy + r0);
        dg.addColorStop(0, theme.discA);
        dg.addColorStop(1, theme.discB);
        ctx.fillStyle = dg;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, 0, TAU);
        ctx.fill();

        ctx.strokeStyle = rgba(theme.ringOff, 0.55);
        ctx.lineWidth = 1.2 * u;
        ctx.beginPath();
        ctx.arc(cx, cy, r0 - 7 * u, 0, TAU);
        ctx.stroke();

        ctx.strokeStyle = connecting || scanning ? rgba(accent, 0.3) : accent;
        ctx.lineWidth = 3.5 * u;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, 0, TAU);
        ctx.stroke();

        if (connecting) {
          const head = -Math.PI / 2 + ((t * TAU) / 1.35) % TAU;
          drawArcWithTrail(ctx, cx, cy, r0, head, 1.5, 4.5 * u, accent, 0.95);
        } else if (scanning) {
          const endAng = -Math.PI / 2 + progress * TAU;
          ctx.lineCap = 'round';
          ctx.strokeStyle = accent;
          ctx.lineWidth = 4.5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
          ctx.stroke();
          drawGlowDot(ctx, cx + r0 * Math.cos(endAng), cy + r0 * Math.sin(endAng), 4 * u, accent, '#FFFFFF');
        }
      }

      ctx.restore();

      // Keep animating when busy or flashing; otherwise draw single idle frame (battery-friendly like real app!)
      if (connecting || scanning || flashing) {
        raf = requestAnimationFrame(render);
      }
    };

    raf = requestAnimationFrame(render);
    return () => {
      running = false;
      cancelAnimationFrame(raf);
    };
  }, [size, design, dark, theme, simState]);

  const formatTime = (s: number) => {
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    return `${h}:${m}:${sec}`;
  };

  // Classic design on Advanced home shows the shield logo with pulse animation when connecting/scanning
  if (compact && theme.isClassic) {
    return (
      <div className="ws-classic-shield-wrap" onClick={editMode ? undefined : onToggleSim}>
        <img
          src={`${import.meta.env.BASE_URL}assets/ic_fox_shield.png`}
          alt="WilyScout"
          className={`ws-classic-shield ${simState === 'connecting' || simState === 'scanning' ? 'is-pulsing' : ''}`}
        />
        <div className="ws-classic-state" style={{ color: simState === 'on' ? theme.ok : theme.onSurfaceVariant }}>
          {simState === 'on'
            ? 'Подключено · ' + formatTime(seconds)
            : simState === 'connecting'
            ? 'Подключаю…'
            : simState === 'scanning'
            ? `Подбор точек… ${Math.round(scanPct * 100)}%`
            : labelOff}
        </div>
      </div>
    );
  }

  const active = simState === 'on';
  const busy = simState === 'connecting' || simState === 'scanning';

  const stateLabel = active
    ? 'Подключено'
    : simState === 'connecting'
    ? 'Подключаю…'
    : simState === 'scanning'
    ? 'Подбор точек…'
    : labelOff;

  return (
    <div className="ws-orb-outer" style={{ padding: compact ? '2px 0' : '8px 0' }}>
      <div
        className="ws-orb-canvas-wrap"
        style={{ width: size, height: size }}
        onClick={(e) => {
          e.stopPropagation();
          onToggleSim();
        }}
        title="Нажмите, чтобы переключить анимацию: Выкл → Подключение (комета) → Вкл (вспышка) → Подбор (радар/микросхема)"
      >
        <canvas ref={canvasRef} style={{ width: size, height: size, display: 'block' }} />
        <div className="ws-orb-overlay">
          <Power
            size={compact ? 30 : 38}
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
              проверено {Math.round(scanPct * 120)} из 120
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
