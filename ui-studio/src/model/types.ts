export type NodeKind =
  | 'screen'
  | 'accordion'
  | 'card'
  | 'section'
  | 'row'
  | 'orb'
  | 'routeMap'
  | 'button'
  | 'switch'
  | 'checkbox'
  | 'radio'
  | 'toggleGroup'
  | 'spinner'
  | 'input'
  | 'text'
  | 'metricCard'
  | 'top3List'
  | 'appList'
  | 'availList'
  | 'proxyList'
  | 'tonePicker'
  | 'modeSwitch'
  | 'divider';

export type ElementVariant =
  | 'filled'
  | 'tonal'
  | 'outlined'
  | 'text'
  | 'danger'
  | 'header'
  | 'subheader'
  | 'caption'
  | 'mono'
  | 'status';

export interface UIElement {
  id: string;
  kind: NodeKind;
  title: string;
  subtitle?: string;
  value?: string;
  checked?: boolean;
  variant?: ElementVariant;
  options?: string[];
  selectedOption?: number;
  icon?: string;
  customIcon?: string;        // Uploaded data URL (PNG/SVG/JPG) overriding built-in icon
  expanded?: boolean;
  hidden?: boolean;
  androidId?: string;
  stringKey?: string;
  subtitleKey?: string;
  badge?: string;
  /** Screen category: 'simple' | 'route' | 'tab' (for screens only) */
  screenRole?: 'simple' | 'route' | 'tab';
  children?: UIElement[];
}

export type DesignKind = 'premium' | 'soft' | 'glass' | 'classic';
export type ThemeMode = 'dark' | 'light';
export type TunnelSimState = 'off' | 'connecting' | 'on' | 'scanning';
export type DropPosition = 'before' | 'after' | 'inside';

export type ConnectingAnimKind =
  | 'auto'
  | 'comet'
  | 'dual_comets'
  | 'soft_ripples'
  | 'pulse_rings'
  | 'classic_arc'
  | 'none';

export type ScanningAnimKind =
  | 'auto'
  | 'circuit_radar'
  | 'orbit_dots'
  | 'tech_rings'
  | 'classic_progress'
  | 'none';

/**
 * Облако оранжевых точек вокруг кнопки (просьба 07.12): «как на картинке, облако точек переливается».
 * Работает поверх существующего ореола, не заменяя его.
 *  auto       — как в дизайне: в «Премиуме» включено, в остальных дизайнах нет;
 *  dot_cloud  — включить в любом дизайне;
 *  none       — выключено.
 */
export type HaloAnimKind = 'auto' | 'dot_cloud' | 'none';

export type FlashAnimKind =
  | 'auto'
  | 'shield_wave'
  | 'petals'
  | 'glint_wave'
  | 'pulse_burst'
  | 'none';

export type ConnectedIdleAnimKind = 'static' | 'breathe' | 'slow_orbit';
export type RouteMapAnimKind = 'pulses' | 'dashed' | 'static';
export type OrbCenterMode = 'power' | 'fox_logo' | 'fox_shield' | 'custom';

export interface AnimationConfig {
  connecting: ConnectingAnimKind;
  scanning: ScanningAnimKind;
  flash: FlashAnimKind;
  connectedIdle: ConnectedIdleAnimKind;
  routeMap: RouteMapAnimKind;
  /** Облако точек вокруг кнопки (см. [HaloAnimKind]). */
  halo: HaloAnimKind;
  speed: number;           // 0.4 .. 2.5 (1.0 default)
  glowIntensity: number;   // 0 .. 1.8 (1.0 default)
  accentOverride?: string;
  partnerOverride?: string;
}

export interface MediaConfig {
  logoImage?: string;        // Overrides ic_fox_logo.png
  shieldImage?: string;      // Overrides ic_fox_shield.png
  orbCenterMode: OrbCenterMode;
  orbCenterImage?: string;   // Custom image inside PowerOrb
  backgroundImage?: string;  // Custom phone backdrop image
  backgroundOpacity: number; // 0.05 .. 0.9
  backgroundBlur: number;    // 0 .. 20 px
}

export interface AppLayout {
  version: string;
  sourceCommit: string;
  statusBarTitle: string;
  statusBarOnTitle: string;
  brandTitle: string;
  animations?: AnimationConfig;
  media?: MediaConfig;
  screens: UIElement[];
}

export interface DiffChange {
  type: 'moved' | 'renamed' | 'edited' | 'added' | 'removed' | 'hidden' | 'reordered_tabs' | 'visual';
  nodeId: string;
  title: string;
  androidId?: string;
  stringKey?: string;
  detail: string;
}
