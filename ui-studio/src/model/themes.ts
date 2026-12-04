import type { DesignKind, ThemeMode } from './types';

export interface TonePreset {
  id: string;
  name: string;
  swatch: string[];
  accentLight: string;
  accentDark: string;
  partner: string;
}

export const SOFT_TONES: TonePreset[] = [
  { id: 'lavender', name: 'Лаванда', swatch: ['#C9B8F2'], accentLight: '#6B55C0', accentDark: '#C9B8F2', partner: '#F4BCD2' },
  { id: 'mint', name: 'Мята', swatch: ['#A9E4D0'], accentLight: '#28826A', accentDark: '#94DFC7', partner: '#B7DDF8' },
  { id: 'peach', name: 'Персик', swatch: ['#FFCAB0'], accentLight: '#C55D35', accentDark: '#FFB997', partner: '#F7D0B5' },
  { id: 'sky', name: 'Небо', swatch: ['#B3D1F6'], accentLight: '#356EBC', accentDark: '#A5C9F7', partner: '#C8B8F2' },
  { id: 'rose', name: 'Роза', swatch: ['#F6BED2'], accentLight: '#B84370', accentDark: '#F4AEC8', partner: '#F7CEB8' },
  { id: 'vanilla', name: 'Ваниль', swatch: ['#F2DE9A'], accentLight: '#96761E', accentDark: '#EDD582', partner: '#F5C4A8' },
];

export const GLASS_TONES: TonePreset[] = [
  { id: 'cyber', name: 'Киберпанк', swatch: ['#22E1FF', '#FF3DF2'], accentLight: '#0088A8', accentDark: '#22E1FF', partner: '#FF3DF2' },
  { id: 'aurora', name: 'Аврора', swatch: ['#3DFFB0', '#4D8DFF'], accentLight: '#0E9060', accentDark: '#3DFFB0', partner: '#4D8DFF' },
  { id: 'sunset', name: 'Закат', swatch: ['#FF4D8D', '#FFB443'], accentLight: '#C92C65', accentDark: '#FF5E97', partner: '#FFB443' },
  { id: 'violet', name: 'Ультрафиолет', swatch: ['#A066FF', '#38CFFF'], accentLight: '#6B34CC', accentDark: '#A874FF', partner: '#38CFFF' },
  { id: 'acid', name: 'Кислота', swatch: ['#C8FF3D', '#2BF5D0'], accentLight: '#5C8500', accentDark: '#C8FF3D', partner: '#2BF5D0' },
];

export interface PhoneThemeVars {
  bg0: string;
  bg1: string;
  surface: string;
  card: string;
  cardBorder: string;
  navBg: string;
  onSurface: string;
  onSurfaceVariant: string;
  outline: string;
  accent: string;
  accentDeep: string;
  accentSoft: string;
  onAccent: string;
  tonalBg: string;
  tonalText: string;
  partner: string;
  ok: string;
  warn: string;
  error: string;
  blue: string;
  discA: string;
  discB: string;
  ringOff: string;
  mapBg: string;
  isGlass: boolean;
  isClassic: boolean;
}

export function resolvePhoneTheme(
  design: DesignKind,
  mode: ThemeMode,
  softToneIdx: number,
  glassToneIdx: number
): PhoneThemeVars {
  const dark = mode === 'dark';

  if (design === 'classic') {
    if (dark) {
      return {
        bg0: '#14120F',
        bg1: '#14120F',
        surface: '#14120F',
        card: '#201D1A',
        cardBorder: '#3C352F',
        navBg: '#1C1916',
        onSurface: '#E9E1D9',
        onSurfaceVariant: '#D3C8BE',
        outline: '#6F655C',
        accent: '#FFB68A',
        accentDeep: '#EA580C',
        accentSoft: 'rgba(255, 182, 138, 0.16)',
        onAccent: '#532200',
        tonalBg: '#4B3A2E',
        tonalText: '#FFDCC2',
        partner: '#FB923C',
        ok: '#7BD88F',
        warn: '#D7BFA0',
        error: '#FFB4AB',
        blue: '#59C3F0',
        discA: '#2E2A26',
        discB: '#1C1916',
        ringOff: '#4E453D',
        mapBg: '#1B1815',
        isGlass: false,
        isClassic: true,
      };
    }
    return {
      bg0: '#FCF9F6',
      bg1: '#FCF9F6',
      surface: '#FCF9F6',
      card: '#FFFFFF',
      cardBorder: '#D3C8BE',
      navBg: '#F4EDE6',
      onSurface: '#1C1B19',
      onSurfaceVariant: '#4E453D',
      outline: '#80756B',
      accent: '#C2410C',
      accentDeep: '#9A3412',
      accentSoft: 'rgba(194, 65, 12, 0.12)',
      onAccent: '#FFFFFF',
      tonalBg: '#FFDCC2',
      tonalText: '#3C1500',
      partner: '#EA580C',
      ok: '#1B5E20',
      warn: '#8D6E63',
      error: '#B3261E',
      blue: '#1F8FD0',
      discA: '#FFFFFF',
      discB: '#F1E9E2',
      ringOff: '#D3C8BE',
      mapBg: '#EFE6DC',
      isGlass: false,
      isClassic: true,
    };
  }

  if (design === 'soft') {
    const tone = SOFT_TONES[softToneIdx] ?? SOFT_TONES[0];
    const accent = dark ? tone.accentDark : tone.accentLight;
    return {
      bg0: dark ? '#12101A' : '#FAF8FE',
      bg1: dark ? '#1A1626' : '#F3EFFC',
      surface: dark ? '#14111E' : '#FAF8FE',
      card: dark ? 'rgba(32, 27, 46, 0.84)' : 'rgba(255, 255, 255, 0.86)',
      cardBorder: dark ? `${accent}38` : `${accent}29`,
      navBg: dark ? 'rgba(20, 17, 30, 0.94)' : 'rgba(255, 255, 255, 0.92)',
      onSurface: dark ? '#F2EEF9' : '#2C2444',
      onSurfaceVariant: dark ? '#B4ACC6' : '#736D85',
      outline: dark ? '#635B78' : '#A9A6B6',
      accent,
      accentDeep: tone.accentLight,
      accentSoft: `${accent}24`,
      onAccent: dark ? '#1C1530' : '#FFFFFF',
      tonalBg: dark ? `${accent}29` : `${tone.swatch[0]}55`,
      tonalText: dark ? tone.swatch[0] : tone.accentLight,
      partner: tone.partner,
      ok: dark ? '#7BD88F' : '#2E7D32',
      warn: dark ? '#F2C97D' : '#A16207',
      error: dark ? '#FF8A9E' : '#C2415A',
      blue: dark ? '#74C7FF' : '#2D7DD2',
      discA: dark ? '#262038' : '#FFFFFF',
      discB: dark ? '#14111F' : '#F3EEFC',
      ringOff: dark ? '#3B3452' : '#DCD1F7',
      mapBg: dark ? '#161322' : '#F0EBFA',
      isGlass: false,
      isClassic: false,
    };
  }

  if (design === 'glass') {
    const tone = GLASS_TONES[glassToneIdx] ?? GLASS_TONES[0];
    const accent = dark ? tone.accentDark : tone.accentLight;
    return {
      bg0: dark ? '#060913' : '#F2F6FC',
      bg1: dark ? '#0D1324' : '#E7EEF9',
      surface: dark ? '#080C18' : '#F2F6FC',
      card: dark ? 'rgba(18, 25, 44, 0.68)' : 'rgba(255, 255, 255, 0.72)',
      cardBorder: dark ? `${accent}44` : `${accent}36`,
      navBg: dark ? 'rgba(9, 13, 25, 0.92)' : 'rgba(248, 251, 255, 0.9)',
      onSurface: dark ? '#EFF5FF' : '#131A2C',
      onSurfaceVariant: dark ? '#98A7C2' : '#586680',
      outline: dark ? '#4F5E7B' : '#96A5BF',
      accent,
      accentDeep: tone.partner,
      accentSoft: `${accent}22`,
      onAccent: dark ? '#041017' : '#FFFFFF',
      tonalBg: dark ? `${accent}26` : `${accent}1E`,
      tonalText: dark ? accent : tone.accentLight,
      partner: tone.partner,
      ok: dark ? '#4DF59E' : '#15803D',
      warn: dark ? '#FBBF24' : '#B45309',
      error: dark ? '#FF6B7E' : '#DC2626',
      blue: dark ? '#48C8FF' : '#0284C7',
      discA: dark ? '#141D34' : '#FFFFFF',
      discB: dark ? '#090E1B' : '#E9F0FA',
      ringOff: dark ? '#273452' : '#CAD6EA',
      mapBg: dark ? '#0A0F1E' : '#E4ECF8',
      isGlass: true,
      isClassic: false,
    };
  }

  // Default: Premium (Премиум)
  if (dark) {
    return {
      bg0: '#0A0807',
      bg1: '#120E0B',
      surface: '#0F0C0A',
      card: 'rgba(28, 21, 17, 0.82)',
      cardBorder: 'rgba(255, 138, 48, 0.24)',
      navBg: 'rgba(13, 10, 8, 0.95)',
      onSurface: '#F5EFE9',
      onSurfaceVariant: '#B3A89F',
      outline: '#6F645C',
      accent: '#FF8A1F',
      accentDeep: '#F25C05',
      accentSoft: 'rgba(255, 138, 31, 0.16)',
      onAccent: '#FFFFFF',
      tonalBg: '#2E1C0F',
      tonalText: '#FFB36B',
      partner: '#FFB15C',
      ok: '#7BD88F',
      warn: '#FBBF24',
      error: '#FF5A4E',
      blue: '#59C3F0',
      discA: '#211913',
      discB: '#0C0907',
      ringOff: '#3A2E25',
      mapBg: '#0D0A08',
      isGlass: false,
      isClassic: false,
    };
  }

  return {
    bg0: '#FBF7F3',
    bg1: '#F4EDE6',
    surface: '#FBF7F3',
    card: 'rgba(255, 255, 255, 0.9)',
    cardBorder: 'rgba(234, 88, 12, 0.18)',
    navBg: 'rgba(255, 252, 249, 0.96)',
    onSurface: '#1E1915',
    onSurfaceVariant: '#655A52',
    outline: '#9C9189',
    accent: '#EA580C',
    accentDeep: '#C2410C',
    accentSoft: 'rgba(234, 88, 12, 0.12)',
    onAccent: '#FFFFFF',
    tonalBg: '#FCE6D6',
    tonalText: '#9A3A06',
    partner: '#FB923C',
    ok: '#1B5E20',
    warn: '#D97706',
    error: '#DC2626',
    blue: '#1F8FD0',
    discA: '#FFFFFF',
    discB: '#FBEEE2',
    ringOff: '#E6D6C7',
    mapBg: '#EFE6DC',
    isGlass: false,
    isClassic: false,
  };
}
