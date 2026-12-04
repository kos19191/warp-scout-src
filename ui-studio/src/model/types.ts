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

export interface AppLayout {
  version: string;
  sourceCommit: string;
  statusBarTitle: string;
  statusBarOnTitle: string;
  brandTitle: string;
  screens: UIElement[];
}

export interface DiffChange {
  type: 'moved' | 'renamed' | 'edited' | 'added' | 'removed' | 'hidden' | 'reordered_tabs';
  nodeId: string;
  title: string;
  androidId?: string;
  stringKey?: string;
  detail: string;
}
