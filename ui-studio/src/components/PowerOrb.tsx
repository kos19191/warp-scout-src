import React, { useEffect, useRef, useState } from 'react';
import { Power } from 'lucide-react';
import type { PhoneThemeVars } from '../model/themes';
import type {
  AnimationConfig,
  DesignKind,
  MediaConfig,
  ThemeMode,
  TunnelSimState,
} from '../model/types';

interface PowerOrbProps {
  compact?: boolean;
  design: DesignKind;
  themeMode: ThemeMode;
  theme: PhoneThemeVars;
  animations: AnimationConfig;
  media: MediaConfig;
  flashNonce: number;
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
  coreHex: string,
  glowMult = 1
) {
  ctx.fillStyle = rgba(glowHex, 0.3 * glowMult);
  ctx.beginPath();
  ctx.arc(x, y, r * 2.3, 0, TAU);
  ctx.fill();

  ctx.fillStyle = rgba(glowHex, 0.6 * glowMult);
  ctx.beginPath();
  ctx.arc(x, y, r * 1.45, 0, TAU);
  ctx.fill();

  ctx.fillStyle = coreHex;
  ctx.beginPath();
  ctx.arc(x, y, r, 0, TAU);
  ctx.fill();
}

/**
 * «Сеть на воде» вокруг кнопки (просьба 07.12, четвёртая версия).
 *
 * Две семьи линий — кольца и лучи — искажаются ОДНИМ полем смещений, поэтому их пересечения
 * совпадают и рисунок читается как сетка, а не как две наложенные картинки. Поле — сумма четырёх
 * волн по углу плюс мелкая рябь; амплитуда растёт к краю, отчего силуэт мнётся лепестками.
 * Поверх сетки бегут волны света (мелкая и крупная), поэтому она лежит, как на воде.
 *
 * Рисуется пунктирными линиями (setLineDash), а не отдельными точками: точек на кадр вышло бы
 * около 40 000, а линий — 46 колец + 280 лучей. Выглядит так же, считается в разы дешевле.
 *
 * Показывается только пока идёт подключение (в приложении — настройка Proton).
 */
const NET_RINGS = 46;
const NET_SPOKES = 280;

/**
 * Смещение точки сети. [theta] — угол, [r] — радиус, [f] — 0 у кнопки … 1 у внешнего края.
 * Возвращает угол, радиус и величину «лепестка» (нужна для волн света).
 */
function netWarp(theta: number, r: number, t: number, f: number): [number, number, number] {
  const p =
    0.55 * Math.sin(7 * theta + 0.9 + t * 0.11) +
    0.3 * Math.sin(11 * theta - 0.7 - t * 0.07) +
    0.17 * Math.sin(3 * theta + 1.9 + t * 0.05) +
    0.12 * Math.sin(17 * theta + f * 3.1 - t * 0.2);
  const rr = r * (1 + (0.015 + 0.14 * Math.pow(f, 1.3)) * p);
  // Лучи чуть подкручиваются — сетка не выглядит бумажной.
  const tt = theta + 0.06 * Math.sin(f * 5.5 - t * 0.35) * Math.sin(2 * theta + 1.2);
  return [tt, rr, p];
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
  animations,
  media,
  flashNonce,
  simState,
  labelOff,
  onToggleSim,
  editMode,
}: PowerOrbProps) {
  const [seconds, setSeconds] = useState(865);
  const [scanPct, setScanPct] = useState(0.45);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  /** Масштаб кнопки: во время подключения она уходит вглубь, уступая место облаку. */
  const shrinkRef = useRef(1);

  const prevStateRef = useRef<TunnelSimState>(simState);
  const flashStartRef = useRef<number>(0);

  // Trigger flash when transitioning to ON, changing design/flash preset, or clicking "Replay flash"
  useEffect(() => {
    if (simState === 'on' && prevStateRef.current !== 'on') {
      flashStartRef.current = performance.now();
    } else if (simState !== 'on') {
      flashStartRef.current = 0;
    }
    prevStateRef.current = simState;
  }, [simState]);

  useEffect(() => {
    if (simState === 'on') {
      flashStartRef.current = performance.now();
    }
  }, [design, animations.flash, flashNonce, simState]);

  useEffect(() => {
    if (simState !== 'on') return;
    const t = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(t);
  }, [simState]);

  useEffect(() => {
    if (simState !== 'scanning') return;
    let p = 0.08;
    setScanPct(p);
    const t = setInterval(() => {
      p += 0.015 * Math.max(0.4, animations.speed);
      if (p > 0.98) p = 0.06;
      setScanPct(p);
    }, 120);
    return () => clearInterval(t);
  }, [simState, animations.speed]);

  const size = compact ? 186 : 236;
  const dark = themeMode === 'dark';

  // Resolve effective animation style (either auto by design or explicit user override!)
  const effConnecting =
    animations.connecting !== 'auto'
      ? animations.connecting
      : design === 'premium'
      ? 'comet'
      : design === 'soft'
      ? 'soft_ripples'
      : design === 'glass'
      ? 'dual_comets'
      : 'classic_arc';

  const effScanning =
    animations.scanning !== 'auto'
      ? animations.scanning
      : design === 'premium'
      ? 'circuit_radar'
      : design === 'soft'
      ? 'orbit_dots'
      : design === 'glass'
      ? 'tech_rings'
      : 'classic_progress';

  const effFlash =
    animations.flash !== 'auto'
      ? animations.flash
      : design === 'premium'
      ? 'shield_wave'
      : design === 'soft'
      ? 'petals'
      : design === 'glass'
      ? 'glint_wave'
      : 'none';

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

    const acc = animations.accentOverride || theme.accent;
    const accDeep = animations.accentOverride || theme.accentDeep;
    const partner = animations.partnerOverride || theme.partner;
    const core = dark ? '#FFF1E0' : '#FFFFFF';
    const spd = Math.max(0.3, Math.min(3, animations.speed || 1));
    const glowK = Math.max(0, Math.min(2, animations.glowIntensity ?? 1));

    const render = (now: number) => {
      if (!running) return;
      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, size, size);

      const cx = size / 2;
      const cy = size / 2;
      const outer = size / 2;
      const u = size / 318;
      const t = ((now % 3_600_000) / 1000) * spd;
      const flashDur = FLASH_MS / Math.max(0.5, spd);
      const flashElapsed = flashStartRef.current > 0 ? now - flashStartRef.current : flashDur + 1;
      const flashK = Math.min(1, Math.max(0, flashElapsed / flashDur));
      const flashing = simState === 'on' && effFlash !== 'none' && flashK < 1;

      const scanning = simState === 'scanning';
      const connecting = simState === 'connecting';
      const on = simState === 'on';

      // Облако-«цветок» — только пока идёт подключение (в приложении: настройка Proton, просьба
      // 07.12). Чтобы ему было куда расти, кнопка на это время рисуется мельче.
      const haloKind = animations.halo ?? 'auto';
      const haloWanted = haloKind === 'dot_cloud' || (haloKind === 'auto' && design === 'premium');
      const cloudOn = haloWanted && connecting;
      // Кнопка уменьшается и возвращается плавно, а не прыжком: облако раскрывается, кнопка
      // отходит вглубь — и так же плавно обратно, когда подключение закончилось.
      const targetScale = cloudOn ? 0.62 : 1;
      shrinkRef.current += (targetScale - shrinkRef.current) * 0.12;
      if (Math.abs(targetScale - shrinkRef.current) < 0.005) shrinkRef.current = targetScale;
      const shrink = shrinkRef.current;
      const cloudShown = haloWanted && shrink < 0.985;
      // Всё, что было раньше, рисуем в уменьшенном масштабе вокруг центра.
      ctx.save();
      if (shrink < 0.999) {
        ctx.translate(cx, cy);
        ctx.scale(shrink, shrink);
        ctx.translate(-cx, -cy);
      }
      const progress = scanning ? ((t * 0.16) % 0.94) + 0.04 : -1;

      const r0 = outer * (design === 'soft' ? 0.75 : design === 'glass' ? 0.77 : 0.79);
      const r1 = outer * (design === 'soft' ? 0.69 : design === 'glass' ? 0.71 : 0.725);
      const lw = design === 'soft' ? 10 * u : 4.8 * u;

      // 1. Ambient Halo
      let haloAlpha = on
        ? 0.36 + (animations.connectedIdle === 'breathe' ? 0.14 * Math.sin(t * 2.2) : 0)
        : connecting
        ? 0.22 + 0.09 * Math.sin(t * 3.0)
        : scanning
        ? 0.26
        : 0;
      if (flashing) haloAlpha += 0.35 * (1 - easeOut(flashK));
      haloAlpha *= glowK;

      if (haloAlpha > 0.005) {
        const g = ctx.createRadialGradient(cx, cy, r1 * 0.75, cx, cy, outer);
        g.addColorStop(0, rgba(acc, haloAlpha));
        g.addColorStop(0.55, rgba(partner, haloAlpha * 0.4));
        g.addColorStop(1, rgba(acc, 0));
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(cx, cy, outer, 0, TAU);
        ctx.fill();
      }

      // 2. Outer Backdrop Effects (Scanning / Connecting)
      if (scanning && effScanning === 'circuit_radar') {
        const k = (dark ? 1 : 0.85) * Math.max(0.4, glowK);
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

          ctx.fillStyle = rgba(acc, 0.62 * k);
          ctx.beginPath();
          ctx.arc(re * Math.cos(tr.a2), re * Math.sin(tr.a2), 1.6 * u, 0, TAU);
          ctx.fill();

          if (tr.hasChip) {
            ctx.fillStyle = rgba(partner, 0.45 * k);
            ctx.fillRect(rm * Math.cos(tr.a) - 2 * u, rm * Math.sin(tr.a) - 2 * u, 4 * u, 4 * u);
          }
        }
        for (let i = 0; i < 9; i++) {
          const cyc = t * 0.75 + i / 9;
          const idx = (Math.floor(cyc) * 11 + i * 17) % CIRCUIT_TRACES.length;
          const q = cyc - Math.floor(cyc);
          const tr = CIRCUIT_TRACES[idx];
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
          ctx.fillStyle = rgba(dark ? core : partner, 0.95 * fade);
          ctx.beginPath();
          ctx.arc(px, py, 2 * u, 0, TAU);
          ctx.fill();
        }
        ctx.restore();
      } else if (scanning && effScanning === 'tech_rings') {
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(-((t * TAU) / 9) % TAU);
        ctx.setLineDash([4 * u, 6 * u]);
        ctx.strokeStyle = rgba(partner, 0.68);
        ctx.lineWidth = 2 * u;
        ctx.beginPath();
        ctx.arc(0, 0, r0 + 13 * u, 0, TAU);
        ctx.stroke();

        ctx.rotate(((t * TAU) / 4.5) % TAU);
        ctx.setLineDash([16 * u, 10 * u]);
        ctx.strokeStyle = rgba(acc, 0.58);
        ctx.lineWidth = 1.3 * u;
        ctx.beginPath();
        ctx.arc(0, 0, r0 + 23 * u, 0, TAU);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.restore();
      }

      if (connecting && (effConnecting === 'soft_ripples' || effConnecting === 'pulse_rings')) {
        const count = effConnecting === 'pulse_rings' ? 3 : 2;
        for (let i = 0; i < count; i++) {
          const q = (t / 1.7 + i / count) % 1;
          ctx.strokeStyle = rgba(i % 2 === 1 ? partner : acc, (dark ? 0.52 : 0.65) * (1 - q) * glowK);
          ctx.lineWidth = (effConnecting === 'pulse_rings' ? 3.5 : 6 - 5 * q) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0 + (outer - r0 - 3 * u) * easeOut(q), 0, TAU);
          ctx.stroke();
        }
      }

      // 3. Center Disc (Styled per design)
      const discGrad = ctx.createLinearGradient(cx, cy - r1, cx, cy + r1);
      discGrad.addColorStop(0, theme.discA);
      discGrad.addColorStop(1, theme.discB);
      ctx.fillStyle = discGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, r1, 0, TAU);
      ctx.fill();

      if (design === 'soft' || design === 'glass') {
        ctx.save();
        ctx.beginPath();
        ctx.arc(cx, cy, r1, 0, TAU);
        ctx.clip();
        ctx.translate(cx - r1 * 0.1, cy - r1 * 0.48);
        ctx.rotate(design === 'glass' ? -0.25 : 0);
        const sg = ctx.createLinearGradient(0, -r1 * 0.45, 0, r1 * 0.45);
        sg.addColorStop(0, dark ? 'rgba(255,255,255,0.18)' : 'rgba(255,255,255,0.82)');
        sg.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = sg;
        ctx.beginPath();
        ctx.ellipse(0, 0, r1 * 0.76, r1 * 0.44, 0, 0, TAU);
        ctx.fill();
        ctx.restore();
      }

      // Shield watermark (Premium or shield_wave flash)
      if (design === 'premium' || (flashing && effFlash === 'shield_wave')) {
        let sa = scanning ? 0.08 : on ? 0.15 : connecting ? 0.1 : 0.06;
        let sw = 1.5 * u;
        let shieldGlow = 0;
        if (flashing && effFlash === 'shield_wave') {
          const f = flashK < 0.2 ? easeOut(flashK / 0.2) : 1 - easeOut((flashK - 0.2) / 0.8);
          sa += (0.95 - sa) * f;
          sw = (1.6 + 1.6 * f) * u;
          shieldGlow = f;
        }
        if (on || (flashing && effFlash === 'shield_wave')) {
          drawShieldPath(ctx, cx, cy, r1);
          ctx.fillStyle = rgba(acc, (dark ? 0.06 : 0.04) + (flashing ? 0.14 * (1 - flashK) : 0));
          ctx.fill();
        }
        if (shieldGlow > 0) {
          drawShieldPath(ctx, cx, cy, r1);
          ctx.strokeStyle = rgba(acc, 0.24 * shieldGlow * glowK);
          ctx.lineWidth = 10 * u * shieldGlow + sw;
          ctx.stroke();
        }
        drawShieldPath(ctx, cx, cy, r1);
        ctx.strokeStyle = rgba(partner, sa);
        ctx.lineWidth = sw;
        ctx.stroke();
      }

      // 4. Main Ring by state
      ctx.strokeStyle = connecting || scanning ? rgba(acc, 0.22) : theme.ringOff;
      ctx.lineWidth = design === 'soft' ? lw : 3.5 * u;
      ctx.beginPath();
      ctx.arc(cx, cy, r0, 0, TAU);
      ctx.stroke();

      if (scanning && effScanning !== 'none') {
        if (effScanning === 'circuit_radar') {
          const lit = Math.floor(progress * 96);
          for (let i = 0; i < 96; i++) {
            const ang = -Math.PI / 2 + (i / 96) * TAU;
            ctx.strokeStyle = i < lit ? rgba(partner, 0.85) : rgba(acc, 0.22);
            ctx.lineWidth = 1.1 * u;
            ctx.beginPath();
            ctx.moveTo(cx + (r0 - 7 * u) * Math.cos(ang), cy + (r0 - 7 * u) * Math.sin(ang));
            ctx.lineTo(cx + (r0 - 3 * u) * Math.cos(ang), cy + (r0 - 3 * u) * Math.sin(ang));
            ctx.stroke();
          }
        }

        const endAng = -Math.PI / 2 + progress * TAU;
        ctx.lineCap = 'round';
        ctx.strokeStyle = rgba(acc, (dark ? 0.28 : 0.18) * glowK);
        ctx.lineWidth = lw + 6 * u;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
        ctx.stroke();

        const pg = ctx.createLinearGradient(cx - r0, cy - r0, cx + r0, cy + r0);
        pg.addColorStop(0, accDeep);
        pg.addColorStop(1, partner);
        ctx.strokeStyle = pg;
        ctx.lineWidth = lw;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, -Math.PI / 2, endAng);
        ctx.stroke();

        drawGlowDot(ctx, cx + r0 * Math.cos(endAng), cy + r0 * Math.sin(endAng), 4.4 * u, acc, core, glowK);

        if (effScanning === 'orbit_dots') {
          for (let i = 0; i < 3; i++) {
            const ang = (t * 1.4 + (i * TAU) / 3) % TAU;
            const orbitR = r0 + 16 * u;
            drawGlowDot(
              ctx,
              cx + orbitR * Math.cos(ang),
              cy + orbitR * Math.sin(ang),
              4.2 * u,
              i === 1 ? partner : acc,
              '#FFFFFF',
              glowK
            );
          }
        }
      } else if (connecting && effConnecting !== 'none') {
        if (effConnecting === 'dual_comets') {
          const tail = (100 * Math.PI) / 180;
          for (let c = 0; c < 2; c++) {
            const col = c === 1 ? partner : acc;
            const head = -Math.PI / 2 + ((t * TAU) / 1.4) % TAU + c * Math.PI;
            drawArcWithTrail(ctx, cx, cy, r0, head, tail, 10 * u, col, (dark ? 0.32 : 0.22) * glowK);
            drawArcWithTrail(ctx, cx, cy, r0, head, tail, 4.6 * u, col, 0.96);
            drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 3.8 * u, col, '#FFFFFF', glowK);
          }
        } else if (effConnecting === 'comet') {
          const head = -Math.PI / 2 + ((t * TAU) / 1.25) % TAU;
          const tail = (126 * Math.PI) / 180;
          drawArcWithTrail(ctx, cx, cy, r0, head, tail, 11 * u, acc, (dark ? 0.28 : 0.18) * glowK);
          drawArcWithTrail(ctx, cx, cy, r0, head, tail, 5.2 * u, partner, 0.95);
          drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 4.2 * u, acc, core, glowK);
        } else if (effConnecting === 'soft_ripples' || effConnecting === 'classic_arc') {
          const head = -Math.PI / 2 + ((t * TAU) / 1.45) % TAU;
          drawArcWithTrail(ctx, cx, cy, r0, head, 1.75, lw, acc, 0.92);
          drawGlowDot(ctx, cx + r0 * Math.cos(head), cy + r0 * Math.sin(head), 4.2 * u, partner, '#FFFFFF', glowK);
        } else if (effConnecting === 'pulse_rings') {
          const pulse = 0.5 + 0.5 * Math.sin(t * 4.5);
          ctx.strokeStyle = rgba(acc, 0.45 + 0.5 * pulse);
          ctx.lineWidth = lw + 2 * pulse * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();
        }
      } else if (on) {
        if (glowK > 0) {
          ctx.strokeStyle = rgba(acc, (dark ? 0.14 : 0.08) * glowK);
          ctx.lineWidth = 14 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();

          ctx.strokeStyle = rgba(acc, (dark ? 0.32 : 0.2) * glowK);
          ctx.lineWidth = 8.5 * u;
          ctx.beginPath();
          ctx.arc(cx, cy, r0, 0, TAU);
          ctx.stroke();
        }

        const ng = ctx.createLinearGradient(cx - r0, cy - r0, cx + r0, cy + r0);
        ng.addColorStop(0, accDeep);
        ng.addColorStop(0.5, partner);
        ng.addColorStop(1, acc);
        ctx.strokeStyle = ng;
        ctx.lineWidth = lw;
        ctx.beginPath();
        ctx.arc(cx, cy, r0, 0, TAU);
        ctx.stroke();

        // Optional slow idle orbit glint
        if (animations.connectedIdle === 'slow_orbit') {
          const head = -Math.PI / 2 + ((t * TAU) / 4.2) % TAU;
          drawArcWithTrail(ctx, cx, cy, r0, head, 0.75, lw + 1.5 * u, '#FFFFFF', 0.65);
        }
      }

      // 5. Connection Flash Effects!
      if (flashing) {
        const e = easeOut(flashK);
        if (effFlash === 'shield_wave' || effFlash === 'glint_wave' || effFlash === 'pulse_burst') {
          const rr = r0 + (outer - r0 - 2 * u) * e;
          ctx.strokeStyle = rgba(acc, 0.24 * (1 - e) * glowK);
          ctx.lineWidth = (3 * (1 - e) + 6) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, rr, 0, TAU);
          ctx.stroke();

          ctx.strokeStyle = rgba(partner, 0.8 * (1 - e));
          ctx.lineWidth = (3 * (1 - e) + 0.6) * u;
          ctx.beginPath();
          ctx.arc(cx, cy, rr, 0, TAU);
          ctx.stroke();

          if (effFlash === 'pulse_burst' && flashK > 0.2) {
            const e2 = easeOut((flashK - 0.2) / 0.8);
            const rr2 = r0 + (outer - r0 - 2 * u) * e2;
            ctx.strokeStyle = rgba(acc, 0.7 * (1 - e2));
            ctx.lineWidth = 2.4 * (1 - e2) * u;
            ctx.beginPath();
            ctx.arc(cx, cy, rr2, 0, TAU);
            ctx.stroke();
          }

          if (effFlash === 'glint_wave') {
            const head = -Math.PI / 2 + e * TAU;
            drawArcWithTrail(ctx, cx, cy, r0, head, 0.95, 6 * u, '#FFFFFF', 0.92 * (1 - flashK));
          }
        } else if (effFlash === 'petals') {
          for (let i = 0; i < 10; i++) {
            const ang = (i * TAU) / 10 + e * 0.5;
            const rr = r0 + (8 + 26 * e) * u;
            ctx.save();
            ctx.translate(cx + rr * Math.cos(ang), cy + rr * Math.sin(ang));
            ctx.rotate(ang);
            ctx.fillStyle = rgba(i % 2 === 1 ? partner : acc, 0.88 * (1 - e));
            ctx.beginPath();
            ctx.ellipse(0, 0, (9 - 3 * e) * u, (4.5 - 1.5 * e) * u, 0, 0, TAU);
            ctx.fill();
            ctx.restore();
          }
        }
      }

      // Уменьшение кнопки (см. cloudShown) закончилось: облако рисуем в полном масштабе холста.
      ctx.restore();

      // «Сеть на воде»: кольца и лучи по одному полю смещений, пунктиром.
      if (cloudShown) {
        const warm = acc;
        const spark = partner;
        // Пока подключение идёт — сеть полная; на обратном пути тает вместе с кнопкой.
        const cloudFade = Math.min(1, Math.max(0, (1 - shrink) / (1 - 0.62)));
        const rIn = 0.5 * outer;
        const rOut = 0.96 * outer;
        const dash = Math.max(1.1, 1.5 * u);
        const gap = Math.max(1.6, 2.3 * u);
        ctx.setLineDash([dash, gap]);
        ctx.lineCap = 'round';
        const glow = Math.min(1, Math.max(0.5, glowK));
        // Яркость точки сети: мелкая волна + крупные «заливы» света.
        const alphaAt = (crest: number, big: number, k: number) =>
          Math.min(1, 1.35 * (0.15 + 0.85 * crest) * big * k) * cloudFade * glow;

        // 1) кольца
        const RING_SEG = 12;
        for (let i = 0; i < NET_RINGS; i++) {
          const f = i / (NET_RINGS - 1);
          const baseR = rIn + (rOut - rIn) * Math.pow(f, 0.92);
          for (let seg = 0; seg < RING_SEG; seg++) {
            const u0 = (seg / RING_SEG) * TAU;
            const u1 = ((seg + 1) / RING_SEG) * TAU;
            const um = (u0 + u1) / 2;
            const [, , p] = netWarp(um, baseR, t, f);
            const crest = 0.5 + 0.5 * Math.sin(5 * um + f * 11 - t * 0.75 + p * 2.0);
            const big = 0.45 + 0.55 * (0.5 + 0.5 * Math.sin(2 * um + 0.7 + t * 0.22 + f * 2.2));
            const alpha = alphaAt(crest, big, 0.95);
            if (alpha < 0.03) continue;
            ctx.strokeStyle = rgba(crest > 0.85 ? spark : warm, alpha);
            ctx.lineWidth = Math.max(0.8, 0.85 * u);
            ctx.beginPath();
            for (let q = 0; q <= 12; q++) {
              const uu = u0 + ((u1 - u0) * q) / 12;
              const [tt, rr] = netWarp(uu, baseR, t, f);
              const px = cx + Math.cos(tt) * rr;
              const py = cy + Math.sin(tt) * rr * 0.97;
              if (q === 0) ctx.moveTo(px, py);
              else ctx.lineTo(px, py);
            }
            ctx.stroke();
          }
        }

        // 2) лучи — от кнопки к краю, с шагом как у колец: тогда это сетка.
        const SPOKE_SEG = 4;
        for (let j = 0; j < NET_SPOKES; j++) {
          const th0 = (j / NET_SPOKES) * TAU;
          for (let seg = 0; seg < SPOKE_SEG; seg++) {
            const f0 = seg / SPOKE_SEG;
            const f1 = (seg + 1) / SPOKE_SEG;
            const fm = (f0 + f1) / 2;
            const [, , p] = netWarp(th0, rIn + (rOut - rIn) * fm, t, fm);
            const crest = 0.5 + 0.5 * Math.sin(5 * th0 + fm * 11 - t * 0.75 + p * 2.0);
            const big = 0.45 + 0.55 * (0.5 + 0.5 * Math.sin(2 * th0 + 0.7 + t * 0.22 + fm * 2.2));
            const alpha = alphaAt(crest, big, 0.85);
            if (alpha < 0.03) continue;
            ctx.strokeStyle = rgba(crest > 0.85 ? spark : warm, alpha);
            ctx.lineWidth = Math.max(0.7, 0.75 * u);
            ctx.beginPath();
            for (let q = 0; q <= 8; q++) {
              const ff = f0 + ((f1 - f0) * q) / 8;
              const [tt, rr] = netWarp(th0, rIn + (rOut - rIn) * ff, t, ff);
              const px = cx + Math.cos(tt) * rr;
              const py = cy + Math.sin(tt) * rr * 0.97;
              if (q === 0) ctx.moveTo(px, py);
              else ctx.lineTo(px, py);
            }
            ctx.stroke();
          }
        }
        ctx.setLineDash([]);
      }

      const needsLoop =
        connecting ||
        scanning ||
        flashing ||
        cloudShown ||
        Math.abs(targetScale - shrinkRef.current) > 0.005 ||
        (on && animations.connectedIdle !== 'static');

      if (needsLoop) {
        raf = requestAnimationFrame(render);
      }
    };

    raf = requestAnimationFrame(render);
    return () => {
      running = false;
      cancelAnimationFrame(raf);
    };
  }, [size, design, dark, theme, simState, animations, effConnecting, effScanning, effFlash, flashNonce]);

  const formatTime = (s: number) => {
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    return `${h}:${m}:${sec}`;
  };

  const shieldSrc = media.shieldImage || `${import.meta.env.BASE_URL}assets/ic_fox_shield.png`;
  const logoSrc = media.logoImage || `${import.meta.env.BASE_URL}assets/ic_fox_logo.png`;

  if (compact && theme.isClassic) {
    return (
      <div className="ws-classic-shield-wrap" onClick={editMode ? undefined : onToggleSim}>
        <img
          src={shieldSrc}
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
  const accentColor = animations.accentOverride || theme.accent;

  const stateLabel = active
    ? 'Подключено'
    : simState === 'connecting'
    ? 'Подключаю…'
    : simState === 'scanning'
    ? 'Подбор точек…'
    : labelOff;

  const renderCenterVisual = () => {
    const iconSize = compact ? 32 : 42;
    if (media.orbCenterMode === 'fox_logo') {
      return <img src={logoSrc} alt="" className="ws-orb-center-img" style={{ width: iconSize, height: iconSize }} />;
    }
    if (media.orbCenterMode === 'fox_shield') {
      return <img src={shieldSrc} alt="" className="ws-orb-center-img" style={{ width: iconSize + 6, height: iconSize + 6 }} />;
    }
    if (media.orbCenterMode === 'custom' && media.orbCenterImage) {
      return (
        <img
          src={media.orbCenterImage}
          alt=""
          className="ws-orb-center-img"
          style={{ width: iconSize + 8, height: iconSize + 8 }}
        />
      );
    }
    return (
      <Power
        size={compact ? 30 : 38}
        strokeWidth={2.2}
        color={active ? accentColor : busy ? theme.warn : theme.onSurfaceVariant}
      />
    );
  };

  return (
    <div className="ws-orb-outer" style={{ padding: compact ? '2px 0' : '8px 0' }}>
      <div
        className="ws-orb-canvas-wrap"
        style={{ width: size, height: size }}
        onClick={(e) => {
          e.stopPropagation();
          onToggleSim();
        }}
        title="Нажмите для смены состояния анимации (Выкл → Подключение → Вкл → Подбор)"
      >
        <canvas ref={canvasRef} style={{ width: size, height: size, display: 'block' }} />
        <div className="ws-orb-overlay">
          {renderCenterVisual()}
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
