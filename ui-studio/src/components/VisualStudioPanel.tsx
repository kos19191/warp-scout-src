import React, { useRef } from 'react';
import { Sparkles, Image as ImageIcon, Upload, RotateCcw, Play } from 'lucide-react';
import { DEFAULT_ANIMATIONS, DEFAULT_MEDIA } from '../model/initialLayout';
import type {
  AnimationConfig,
  ConnectedIdleAnimKind,
  ConnectingAnimKind,
  FlashAnimKind,
  HaloAnimKind,
  MediaConfig,
  OrbCenterMode,
  RouteMapAnimKind,
  ScanningAnimKind,
  TunnelSimState,
} from '../model/types';

interface VisualStudioPanelProps {
  animations: AnimationConfig;
  media: MediaConfig;
  onChangeAnimations: (patch: Partial<AnimationConfig>) => void;
  onChangeMedia: (patch: Partial<MediaConfig>) => void;
  onResetAnimations: () => void;
  onResetMedia: () => void;
  onPreviewState: (state: TunnelSimState) => void;
  onReplayFlash: () => void;
}

/** Reads an uploaded image file and resizes it smoothly if huge so saved-layout.json stays lightweight. */
export function readImageFileAsDataUrl(file: File, maxDim = 512): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Не удалось прочитать файл'));
    reader.onload = () => {
      const raw = String(reader.result);
      // Keep SVG or small files as-is
      if (file.type === 'image/svg+xml' || raw.length < 120_000) {
        resolve(raw);
        return;
      }
      const img = new Image();
      img.onload = () => {
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          resolve(raw);
          return;
        }
        ctx.drawImage(img, 0, 0, w, h);
        resolve(canvas.toDataURL('image/png'));
      };
      img.onerror = () => resolve(raw);
      img.src = raw;
    };
    reader.readAsDataURL(file);
  });
}

function ImageUploadRow({
  label,
  hint,
  previewSrc,
  hasCustom,
  maxDim = 384,
  onUpload,
  onReset,
}: {
  label: string;
  hint: string;
  previewSrc?: string;
  hasCustom: boolean;
  maxDim?: number;
  onUpload: (dataUrl: string) => void;
  onReset: () => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const dataUrl = await readImageFileAsDataUrl(file, maxDim);
      onUpload(dataUrl);
    } catch {
      alert('Не удалось загрузить изображение.');
    }
  };

  return (
    <div className="media-upload-row">
      <div className="media-thumb-box">
        {previewSrc ? (
          <img src={previewSrc} alt="" className="media-thumb-img" />
        ) : (
          <ImageIcon size={16} color="#94a0b8" />
        )}
      </div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div className="media-row-title">{label}</div>
        <div className="media-row-hint">{hint}</div>
      </div>
      <input
        ref={inputRef}
        type="file"
        accept="image/png,image/jpeg,image/webp,image/svg+xml,image/gif"
        style={{ display: 'none' }}
        onChange={handleFile}
      />
      <button
        type="button"
        className="icon-action-btn"
        title="Загрузить свою картинку"
        onClick={() => inputRef.current?.click()}
      >
        <Upload size={13} />
      </button>
      {hasCustom && (
        <button
          type="button"
          className="icon-action-btn"
          title="Вернуть стандартную"
          onClick={onReset}
        >
          <RotateCcw size={13} />
        </button>
      )}
    </div>
  );
}

export function VisualStudioPanel({
  animations,
  media,
  onChangeAnimations,
  onChangeMedia,
  onResetAnimations,
  onResetMedia,
  onPreviewState,
  onReplayFlash,
}: VisualStudioPanelProps) {
  const baseUrl = import.meta.env.BASE_URL;

  return (
    <div className="inspector-scroll">
      {/* === АНИМАЦИИ === */}
      <div className="insp-section-box">
        <div className="insp-section-title" style={{ justifyContent: 'space-between' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <Sparkles size={13} /> Анимации кнопки и карты
          </span>
          <button
            type="button"
            className="text-reset-link"
            onClick={onResetAnimations}
            title="Сбросить настройки анимаций"
          >
            Сброс
          </button>
        </div>

        <div className="insp-field">
          <label className="insp-label">Анимация при подключении</label>
          <select
            className="insp-select"
            value={animations.connecting}
            onChange={(e) => {
              onChangeAnimations({ connecting: e.target.value as ConnectingAnimKind });
              onPreviewState('connecting');
            }}
          >
            <option value="auto">По дизайну (авто)</option>
            <option value="comet">Неоновая комета (Премиум)</option>
            <option value="dual_comets">Две кометы (Стекло)</option>
            <option value="soft_ripples">Мягкие волны + дуга (Нежный)</option>
            <option value="pulse_rings">Пульсирующий радар-импульс</option>
            <option value="classic_arc">Классическая дуга</option>
            <option value="none">Без анимации</option>
          </select>
        </div>

        <div className="insp-field">
          <label className="insp-label">Анимация при подборе точек</label>
          <select
            className="insp-select"
            value={animations.scanning}
            onChange={(e) => {
              onChangeAnimations({ scanning: e.target.value as ScanningAnimKind });
              onPreviewState('scanning');
            }}
          >
            <option value="auto">По дизайну (авто)</option>
            <option value="circuit_radar">Микросхема + радар (Премиум)</option>
            <option value="orbit_dots">Орбитальные точки (Нежный)</option>
            <option value="tech_rings">Двойные пунктирные кольца (Стекло)</option>
            <option value="classic_progress">Классический прогресс</option>
            <option value="none">Без анимации</option>
          </select>
        </div>

        <div className="insp-field">
          <label className="insp-label">Вспышка при успешном подключении</label>
          <div style={{ display: 'flex', gap: 6 }}>
            <select
              className="insp-select"
              value={animations.flash}
              onChange={(e) => {
                onChangeAnimations({ flash: e.target.value as FlashAnimKind });
                onPreviewState('on');
                onReplayFlash();
              }}
            >
              <option value="auto">По дизайну (авто)</option>
              <option value="shield_wave">Щит + волна (Премиум)</option>
              <option value="petals">10 лепестков (Нежный)</option>
              <option value="glint_wave">Белый блик + волна (Стекло)</option>
              <option value="pulse_burst">Двойная волна</option>
              <option value="none">Без вспышки</option>
            </select>
            <button
              type="button"
              className="insp-btn-primary"
              title="Повторить вспышку прямо сейчас"
              onClick={() => {
                onPreviewState('on');
                onReplayFlash();
              }}
            >
              <Play size={12} />
            </button>
          </div>
        </div>

        <div className="insp-field">
          <label className="insp-label">Когда подключено (фоновый режим)</label>
          <select
            className="insp-select"
            value={animations.connectedIdle}
            onChange={(e) => {
              onChangeAnimations({ connectedIdle: e.target.value as ConnectedIdleAnimKind });
              onPreviewState('on');
            }}
          >
            <option value="static">Статично (как в оригинале, бережёт батарею)</option>
            <option value="breathe">Мягкое дыхание ореола</option>
            <option value="slow_orbit">Медленный световой блик по кольцу</option>
          </select>
        </div>

        <div className="insp-field">
          <label className="insp-label">Облако точек вокруг кнопки (как на картинке)</label>
          <select
            className="insp-select"
            value={animations.halo ?? 'auto'}
            onChange={(e) => onChangeAnimations({ halo: e.target.value as HaloAnimKind })}
          >
            <option value="auto">По дизайну (в «Премиуме» включено)</option>
            <option value="dot_cloud">Включить во всех дизайнах</option>
            <option value="none">Без облака (только ореол)</option>
          </select>
          <div className="insp-hint">
            Вид сверху на круговую волновую сетку из оранжевых и медных микроточек: расходящиеся
            круги «как звук», мелкая рябь и общий пульс. Гребни светятся, провалы гаснут — видно
            рельеф. Бесшовный цикл 12 с. Появляется только пока идёт подключение (в приложении —
            настройка Proton): кнопка плавно уходит вглубь, вместо окна раскрывается сетка.
          </div>
        </div>

        <div className="insp-field">
          <label className="insp-label">Анимация на экране «Маршрут»</label>
          <select
            className="insp-select"
            value={animations.routeMap}
            onChange={(e) => onChangeAnimations({ routeMap: e.target.value as RouteMapAnimKind })}
          >
            <option value="pulses">Бегущие световые импульсы</option>
            <option value="dashed">Движущийся пунктир</option>
            <option value="static">Статичная схема</option>
          </select>
        </div>

        <div className="insp-field">
          <label className="insp-label">
            Скорость анимации: <strong>{animations.speed.toFixed(1)}×</strong>
          </label>
          <input
            type="range"
            min={0.4}
            max={2.5}
            step={0.1}
            value={animations.speed}
            onChange={(e) => onChangeAnimations({ speed: Number(e.target.value) })}
          />
        </div>

        <div className="insp-field">
          <label className="insp-label">
            Яркость свечения: <strong>{Math.round(animations.glowIntensity * 100)}%</strong>
          </label>
          <input
            type="range"
            min={0}
            max={1.8}
            step={0.1}
            value={animations.glowIntensity}
            onChange={(e) => onChangeAnimations({ glowIntensity: Number(e.target.value) })}
          />
        </div>

        <div className="insp-field">
          <label className="insp-label">Свои цвета анимации (переопределение)</label>
          <div className="color-override-row">
            <label className="color-chip-label">
              <input
                type="color"
                value={animations.accentOverride || '#ff8a1f'}
                onChange={(e) => onChangeAnimations({ accentOverride: e.target.value })}
              />
              Основной
            </label>
            <label className="color-chip-label">
              <input
                type="color"
                value={animations.partnerOverride || '#ffb15c'}
                onChange={(e) => onChangeAnimations({ partnerOverride: e.target.value })}
              />
              Второй
            </label>
            {(animations.accentOverride || animations.partnerOverride) && (
              <button
                type="button"
                className="text-reset-link"
                onClick={() =>
                  onChangeAnimations({ accentOverride: undefined, partnerOverride: undefined })
                }
              >
                По теме
              </button>
            )}
          </div>
        </div>
      </div>

      {/* === КАРТИНКИ И ЛОГОТИПЫ === */}
      <div className="insp-section-box">
        <div className="insp-section-title" style={{ justifyContent: 'space-between' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <ImageIcon size={13} /> Картинки, логотипы и фон
          </span>
          <button
            type="button"
            className="text-reset-link"
            onClick={onResetMedia}
            title="Вернуть все стандартные картинки"
          >
            Сброс
          </button>
        </div>

        <ImageUploadRow
          label="Логотип приложения"
          hint="ic_fox_logo.png (шапка и панель статуса)"
          previewSrc={media.logoImage || `${baseUrl}assets/ic_fox_logo.png`}
          hasCustom={Boolean(media.logoImage)}
          maxDim={256}
          onUpload={(dataUrl) => onChangeMedia({ logoImage: dataUrl })}
          onReset={() => onChangeMedia({ logoImage: undefined })}
        />

        <ImageUploadRow
          label="Эмблема / Щит"
          hint="ic_fox_shield.png (классический вид / орб)"
          previewSrc={media.shieldImage || `${baseUrl}assets/ic_fox_shield.png`}
          hasCustom={Boolean(media.shieldImage)}
          maxDim={384}
          onUpload={(dataUrl) => onChangeMedia({ shieldImage: dataUrl })}
          onReset={() => onChangeMedia({ shieldImage: undefined })}
        />

        <div className="insp-field">
          <label className="insp-label">Картинка в центре кнопки-кольца</label>
          <select
            className="insp-select"
            value={media.orbCenterMode}
            onChange={(e) => onChangeMedia({ orbCenterMode: e.target.value as OrbCenterMode })}
          >
            <option value="power">Стандартный значок питания</option>
            <option value="fox_logo">Логотип приложения</option>
            <option value="fox_shield">Эмблема / Щит</option>
            <option value="custom">Своя картинка (загрузить ниже)</option>
          </select>
        </div>

        {media.orbCenterMode === 'custom' && (
          <ImageUploadRow
            label="Картинка внутри кнопки"
            hint="PNG / SVG с прозрачным фоном"
            previewSrc={media.orbCenterImage}
            hasCustom={Boolean(media.orbCenterImage)}
            maxDim={256}
            onUpload={(dataUrl) => onChangeMedia({ orbCenterImage: dataUrl })}
            onReset={() => onChangeMedia({ orbCenterImage: undefined, orbCenterMode: 'power' })}
          />
        )}

        <ImageUploadRow
          label="Фон экрана (обои)"
          hint="Необязательная картинка позади карточек"
          previewSrc={media.backgroundImage}
          hasCustom={Boolean(media.backgroundImage)}
          maxDim={720}
          onUpload={(dataUrl) => onChangeMedia({ backgroundImage: dataUrl })}
          onReset={() =>
            onChangeMedia({
              backgroundImage: undefined,
              backgroundOpacity: DEFAULT_MEDIA.backgroundOpacity,
              backgroundBlur: DEFAULT_MEDIA.backgroundBlur,
            })
          }
        />

        {media.backgroundImage && (
          <>
            <div className="insp-field">
              <label className="insp-label">
                Прозрачность фона: <strong>{Math.round(media.backgroundOpacity * 100)}%</strong>
              </label>
              <input
                type="range"
                min={0.05}
                max={0.9}
                step={0.05}
                value={media.backgroundOpacity}
                onChange={(e) => onChangeMedia({ backgroundOpacity: Number(e.target.value) })}
              />
            </div>
            <div className="insp-field">
              <label className="insp-label">
                Размытие фона: <strong>{media.backgroundBlur} px</strong>
              </label>
              <input
                type="range"
                min={0}
                max={20}
                step={1}
                value={media.backgroundBlur}
                onChange={(e) => onChangeMedia({ backgroundBlur: Number(e.target.value) })}
              />
            </div>
          </>
        )}
      </div>

      <div className="media-tip-note">
        Чтобы заменить иконку отдельного пункта меню, вкладки или карточки — выбери его на экране и открой вкладку <strong>«Элемент»</strong> выше. Все картинки и анимации сохраняются прямо в <code>saved-layout.json</code>.
      </div>
    </div>
  );
}

export { DEFAULT_ANIMATIONS, DEFAULT_MEDIA };
