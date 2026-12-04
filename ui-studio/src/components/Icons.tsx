import React from 'react';
import {
  Home,
  Radar,
  GitBranch,
  ShieldCheck,
  Settings,
  ScrollText,
  Route,
  Server,
  Layers,
  Globe,
  Wifi,
  Send,
  Sparkles,
  Sliders,
  Share2,
  Archive,
  RefreshCw,
  Palette,
  RotateCcw,
  Info,
  Play,
  Zap,
  Map,
  Folder,
} from 'lucide-react';

export const ICON_CHOICES: { key: string; label: string }[] = [
  { key: 'home', label: 'Дом' },
  { key: 'scan', label: 'Радар' },
  { key: 'routes', label: 'Маршруты' },
  { key: 'bypass', label: 'Щит' },
  { key: 'settings', label: 'Шестерёнка' },
  { key: 'log', label: 'Журнал' },
  { key: 'route', label: 'Путь' },
  { key: 'server', label: 'Сервер' },
  { key: 'cards', label: 'Слои' },
  { key: 'avail', label: 'Глобус' },
  { key: 'dpi', label: 'Wi-Fi' },
  { key: 'tg', label: 'Самолётик' },
  { key: 'auto', label: 'Искры' },
  { key: 'conn', label: 'Ползунки' },
  { key: 'export', label: 'Поделиться' },
  { key: 'backup', label: 'Архив' },
  { key: 'update', label: 'Обновить' },
  { key: 'theme', label: 'Палитра' },
  { key: 'reset', label: 'Сброс' },
  { key: 'about', label: 'Инфо' },
  { key: 'play', label: 'Старт' },
  { key: 'zap', label: 'Молния' },
  { key: 'map', label: 'Карта' },
  { key: 'folder', label: 'Папка' },
];

export function AppIcon({
  name,
  customIcon,
  size = 18,
  color,
}: {
  name?: string;
  customIcon?: string;
  size?: number;
  color?: string;
}) {
  if (customIcon) {
    return (
      <img
        src={customIcon}
        alt=""
        style={{
          width: size,
          height: size,
          objectFit: 'contain',
          borderRadius: Math.max(3, Math.round(size * 0.2)),
          display: 'block',
        }}
      />
    );
  }
  const props = { size, color, strokeWidth: 1.9 };
  switch (name) {
    case 'home':
      return <Home {...props} />;
    case 'scan':
      return <Radar {...props} />;
    case 'routes':
      return <GitBranch {...props} />;
    case 'bypass':
      return <ShieldCheck {...props} />;
    case 'settings':
      return <Settings {...props} />;
    case 'log':
      return <ScrollText {...props} />;
    case 'route':
      return <Route {...props} />;
    case 'server':
      return <Server {...props} />;
    case 'cards':
      return <Layers {...props} />;
    case 'avail':
      return <Globe {...props} />;
    case 'dpi':
      return <Wifi {...props} />;
    case 'tg':
      return <Send {...props} />;
    case 'auto':
      return <Sparkles {...props} />;
    case 'conn':
      return <Sliders {...props} />;
    case 'export':
      return <Share2 {...props} />;
    case 'backup':
      return <Archive {...props} />;
    case 'update':
    case 'rescan':
      return <RefreshCw {...props} />;
    case 'theme':
      return <Palette {...props} />;
    case 'reset':
      return <RotateCcw {...props} />;
    case 'about':
      return <Info {...props} />;
    case 'play':
      return <Play {...props} />;
    case 'zap':
      return <Zap {...props} />;
    case 'map':
      return <Map {...props} />;
    default:
      return <Folder {...props} />;
  }
}
