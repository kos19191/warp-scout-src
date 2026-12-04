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

export function AppIcon({
  name,
  size = 18,
  color,
}: {
  name?: string;
  size?: number;
  color?: string;
}) {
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
