import type { AdvancedCapabilities, AdvancedConfigCandidate } from '../types/advanced';
import type { Preset } from '../types/engine';
import { serializeVerifiedAdvancedConfig } from './advancedSerializer';
import { validateAdvancedCandidate } from './advancedValidator';
import { parseAdvancedArguments, verifiedAdvancedConfigToCandidate } from './argsParser';
import { validateImportedPreset } from './presetValidator';

const MAX_PRESET_ID_LEN = 64;

export function slugifyPresetId(text: string): string {
  const slug = text
    .toString()
    .toLowerCase()
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9_-]+/g, '')
    .replace(/--+/g, '-')
    .replace(/^-+/, '')
    .replace(/-+$/, '');
  return slug.slice(0, MAX_PRESET_ID_LEN);
}

export function resolveSafeCustomPresetId(
  name: string,
  existingPresets: ReadonlyArray<Pick<Preset, 'id' | 'isCustom'>>,
): string {
  const baseSlug = slugifyPresetId(name) || `custom-${Date.now()}`;
  const allIds = new Set<string>(['default', ...existingPresets.map((p) => p.id)]);
  if (!allIds.has(baseSlug)) {
    return baseSlug.slice(0, MAX_PRESET_ID_LEN);
  }

  const suffix = '-custom';
  const primary = `${baseSlug.slice(0, MAX_PRESET_ID_LEN - suffix.length)}${suffix}`;
  if (!allIds.has(primary)) {
    return primary;
  }
  let counter = 2;
  while (counter < 1000) {
    const numberedSuffix = `-custom-${counter}`;
    const candidate = `${baseSlug.slice(0, MAX_PRESET_ID_LEN - numberedSuffix.length)}${numberedSuffix}`;
    if (!allIds.has(candidate)) {
      return candidate;
    }
    counter += 1;
  }
  const tsSuffix = `-custom-${Date.now()}`;
  return `${baseSlug.slice(0, MAX_PRESET_ID_LEN - tsSuffix.length)}${tsSuffix}`;
}

export type PreparedImportResult =
  | {
      ok: true;
      preset: Preset;
      candidate: AdvancedConfigCandidate;
      invalidArgs: string[];
    }
  | {
      ok: false;
      error: string;
    };

export function prepareImportedPreset(
  rawJson: unknown,
  capabilities: AdvancedCapabilities,
  existingPresets: ReadonlyArray<Pick<Preset, 'id' | 'isCustom'>>,
  language: 'tr' | 'en' = 'tr',
): PreparedImportResult {
  const structural = validateImportedPreset(rawJson, language);
  if (!structural.ok) {
    return { ok: false, error: structural.error };
  }

  const parseResult = parseAdvancedArguments(structural.preset.args, capabilities);
  const parseErrors = parseResult.diagnostics.filter((diagnostic) => diagnostic.severity === 'error');
  if (parseErrors.length > 0) {
    return {
      ok: false,
      error: parseErrors.map((diagnostic) => diagnostic.message).join('; '),
    };
  }
  const validationResult = validateAdvancedCandidate(parseResult.candidate, capabilities);
  if (!validationResult.valid) {
    return {
      ok: false,
      error: validationResult.errors.map((issue) => issue.message).join('; '),
    };
  }

  const sanitizedArgs = serializeVerifiedAdvancedConfig(validationResult.config);
  const invalidArgs = parseResult.diagnostics.map((diagnostic) => diagnostic.argument);
  const safeId = resolveSafeCustomPresetId(
    structural.preset.label || `imported-${Date.now()}`,
    existingPresets,
  );

  const preset: Preset = {
    ...structural.preset,
    id: safeId,
    args: sanitizedArgs,
    isCustom: true,
    category: 'custom',
  };

  return {
    ok: true,
    preset,
    candidate: verifiedAdvancedConfigToCandidate(validationResult.config),
    invalidArgs,
  };
}
