import type { StructuredLogEvent, StructuredLogLevel } from '../types/ipc';
import { structuredLogTemplates, type Language } from './translations';

export interface FormattedLogEntry {
  content: string;
  level: StructuredLogLevel;
}

function localizeParamValue(key: string, value: string, language: Language): string {
  const tr = language === 'tr';
  if (key === 'cache' || key === 'adblock') {
    if (value === 'true') return tr ? 'açık' : 'on';
    if (value === 'false') return tr ? 'kapalı' : 'off';
  }
  if (key === 'restarted') {
    if (value === 'true') return tr ? 'yeniden başlatıldı' : 'restarted';
    if (value === 'false') return tr ? 'çalışmıyor' : 'not running';
  }
  if (key === 'proxy' && value === 'direct') {
    return tr ? 'doğrudan' : 'direct';
  }
  if (key === 'reason') {
    if (value === 'missing') return tr ? 'bulunamadı' : 'missing';
    if (value === 'damaged') return tr ? 'bozulmuştu' : 'damaged';
  }
  return value;
}

export function formatStructuredLog(
  event: StructuredLogEvent,
  language: Language,
): FormattedLogEntry {
  const templates = structuredLogTemplates[language] ?? structuredLogTemplates.en;
  const template = templates[event.code];
  const prefix = `[${event.category}] `;

  if (!template) {
    const serialized = Object.entries(event.params ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    return {
      content: serialized ? `${prefix}${event.code} (${serialized})` : `${prefix}${event.code}`,
      level: event.level,
    };
  }

  const interpolated = template.replace(/\{([a-zA-Z0-9_]+)\}/g, (_match, key: string) => {
    const raw = event.params?.[key];
    if (raw === undefined) return '';
    return localizeParamValue(key, raw, language);
  });

  return {
    content: `${prefix}${interpolated}`,
    level: event.level,
  };
}
