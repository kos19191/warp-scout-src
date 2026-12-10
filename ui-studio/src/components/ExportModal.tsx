import React, { useMemo, useRef, useState } from 'react';
import { X, Copy, Check, Download, Upload, Save, FileText, FileJson, GitCompare } from 'lucide-react';
import { computeDiff, generateMigrationMarkdown } from '../model/treeOps';
import type { AppLayout } from '../model/types';

interface ExportModalProps {
  original: AppLayout;
  current: AppLayout;
  onClose: () => void;
  onImportJson: (layout: AppLayout) => void;
  onSaveToRepo: () => Promise<void>;
}

export function ExportModal({
  original,
  current,
  onClose,
  onImportJson,
  onSaveToRepo,
}: ExportModalProps) {
  const [tab, setTab] = useState<'diff' | 'markdown' | 'json'>('diff');
  const [copied, setCopied] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const changes = useMemo(() => computeDiff(original, current), [original, current]);
  const markdown = useMemo(() => generateMigrationMarkdown(original, current), [original, current]);
  const jsonText = useMemo(() => JSON.stringify(current, null, 2), [current]);

  const handleCopy = async (txt: string) => {
    await navigator.clipboard.writeText(txt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const isStaticHost = import.meta.env.PROD;

  const handleSave = async () => {
    if (isStaticHost) {
      handleDownload(jsonText, 'saved-layout.json', 'application/json');
      setSaveMsg(
        'Файл saved-layout.json скачан! Положи его в папку ui-studio/saved-layout.json в своём форке на GitHub — и GitHub Actions автоматически применит твой макет при сборке APK.'
      );
      return;
    }
    setSaving(true);
    setSaveMsg(null);
    try {
      await onSaveToRepo();
      setSaveMsg('Сохранено в ui-studio/saved-layout.json и ui-studio/MIGRATION_PLAN.md!');
    } catch {
      handleDownload(jsonText, 'saved-layout.json', 'application/json');
      setSaveMsg(
        'Локальный сервер записи недоступен — файл saved-layout.json скачан на диск. Положи его в ui-studio/saved-layout.json перед сборкой.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result)) as AppLayout;
        if (parsed && Array.isArray(parsed.screens)) {
          onImportJson(parsed);
          onClose();
        }
      } catch {
        alert('Не удалось прочитать JSON-файл макета.');
      }
    };
    reader.readAsText(f);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <div className="modal-title">Перенос макета в WilyScout</div>
            <div className="modal-sub">
              Изменений относительно <code>1.10.51-beta3-27</code>: <strong>{changes.length}</strong> · Положи <code>saved-layout.json</code> в <code>ui-studio/</code> своего форка — GitHub Actions применит его при сборке APK
            </div>
          </div>
          <button type="button" className="icon-action-btn" onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <div className="modal-tabs">
          <button type="button" className={tab === 'diff' ? 'is-active' : ''} onClick={() => setTab('diff')}>
            <GitCompare size={14} /> Изменения ({changes.length})
          </button>
          <button type="button" className={tab === 'markdown' ? 'is-active' : ''} onClick={() => setTab('markdown')}>
            <FileText size={14} /> План для Android (.md)
          </button>
          <button type="button" className={tab === 'json' ? 'is-active' : ''} onClick={() => setTab('json')}>
            <FileJson size={14} /> JSON-схема
          </button>
        </div>

        <div className="modal-body">
          {tab === 'diff' && (
            <div className="diff-list">
              {changes.length === 0 ? (
                <div className="diff-empty">
                  Пока нет отличий от оригинала <code>WilyScout 1.10.51-beta3-27</code>. Переместите пункты меню или измените тексты — все правки появятся здесь автоматически.
                </div>
              ) : (
                changes.map((c, idx) => (
                  <div key={`${c.nodeId}-${idx}`} className={`diff-item type-${c.type}`}>
                    <span className="diff-badge">{c.type}</span>
                    <div style={{ flex: 1 }}>
                      <div className="diff-title">
                        {c.title}
                        {c.androidId && <code>#{c.androidId}</code>}
                        {c.stringKey && <code>@string/{c.stringKey}</code>}
                      </div>
                      <div className="diff-detail">{c.detail}</div>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {tab === 'markdown' && <pre className="modal-code">{markdown}</pre>}
          {tab === 'json' && <pre className="modal-code">{jsonText}</pre>}
        </div>

        {saveMsg && <div className="modal-save-msg">{saveMsg}</div>}

        <div className="modal-footer">
          <input ref={fileRef} type="file" accept="application/json" style={{ display: 'none' }} onChange={handleFile} />
          <button type="button" className="tb-btn" onClick={() => fileRef.current?.click()}>
            <Upload size={14} /> Загрузить JSON
          </button>
          <button
            type="button"
            className="tb-btn"
            onClick={() =>
              handleDownload(
                tab === 'json' ? jsonText : markdown,
                tab === 'json' ? 'wilyscout-layout.json' : 'MIGRATION_PLAN.md',
                tab === 'json' ? 'application/json' : 'text/markdown'
              )
            }
          >
            <Download size={14} /> Скачать {tab === 'json' ? '.json' : '.md'}
          </button>
          <button
            type="button"
            className="tb-btn"
            onClick={() => handleCopy(tab === 'json' ? jsonText : markdown)}
          >
            {copied ? <Check size={14} /> : <Copy size={14} />}
            {copied ? 'Скопировано' : 'Копировать'}
          </button>
          <button type="button" className="tb-btn is-accent" disabled={saving} onClick={handleSave}>
            <Save size={14} />{' '}
            {saving
              ? 'Сохраняю…'
              : isStaticHost
              ? 'Скачать saved-layout.json для сборки APK'
              : 'Сохранить в ветку репозитория'}
          </button>
        </div>
      </div>
    </div>
  );
}
