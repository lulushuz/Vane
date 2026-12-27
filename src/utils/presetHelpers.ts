import type { AdvancedCapabilities, AdvancedConfig } from '../types/advanced';
import type { Preset } from '../types/engine';
import { serializeVerifiedAdvancedConfig } from './advancedSerializer';
import { verifiedAdvancedConfigToUi } from './advancedUiContract';
import { validateAdvancedCandidate } from './advancedValidator';
import { parseAdvancedArguments } from './argsParser';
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
  const builtInIds = new Set<string>(['default']);
  for (const preset of existingPresets) {
    if (!preset.isCustom) {
      builtInIds.add(preset.id);
    }
  }
  if (!builtInIds.has(baseSlug)) {
    return baseSlug.slice(0, MAX_PRESET_ID_LEN);
  }

  const allIds = new Set<string>(existingPresets.map((p) => p.id));
  const suffix = '-custom';
  const primary = `${baseSlug.slice(0, MAX_PRESET_ID_LEN - suffix.length)}${suffix}`;
  if (!builtInIds.has(primary) && !allIds.has(primary)) {
    return primary;
  }
  let counter = 2;
  while (counter < 1000) {
    const numberedSuffix = `-custom-${counter}`;
    const candidate = `${baseSlug.slice(0, MAX_PRESET_ID_LEN - numberedSuffix.length)}${numberedSuffix}`;
    if (!builtInIds.has(candidate) && !allIds.has(candidate)) {
      return candidate;
    }
    counter += 1;
  }
  return primary;
}

export type PreparedImportResult =
  | {
      ok: true;
      preset: Preset;
      uiConfig: AdvancedConfig;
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
): PreparedImportResult {
  const structural = validateImportedPreset(rawJson);
  if (!structural.ok) {
    return { ok: false, error: structural.error };
  }

  const parseResult = parseAdvancedArguments(structural.preset.args, capabilities);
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

  const uiConfig: AdvancedConfig = {
    ...verifiedAdvancedConfigToUi(validationResult.config),
    invalidArgs,
  };

  return {
    ok: true,
    preset,
    uiConfig,
    invalidArgs,
  };
}
