// @vitest-environment jsdom
import { mockIpc, resetStoreToDefaults } from '../mockIpc';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mockSave = vi.hoisted(() => vi.fn(() => Promise.resolve('/tmp/vane-support-bundle.json')));

vi.mock('@tauri-apps/plugin-dialog', () => ({
  save: mockSave,
}));

import { LogViewer } from '../../components/LogViewer/LogViewer';
import { useEngineStore } from '../../store/engineStore';
import { translations } from '../../utils/translations';
import { FeedbackView } from '../../views/FeedbackView';

beforeEach(() => {
  mockIpc.reset();
  resetStoreToDefaults();
  mockSave.mockReset();
  mockSave.mockResolvedValue('/tmp/vane-support-bundle.json');
});

afterEach(() => {
  cleanup();
});

describe('LogViewer copy and clear interactions', () => {
  it('renders logs, copies formatted lines to clipboard, and clears via store invoking clear_recent_logs', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const sampleLogs = [
      { id: '2', timestamp: new Date('2026-01-01T12:00:02Z'), content: '[DNS] Ready', level: 'info' as const },
      { id: '1', timestamp: new Date('2026-01-01T12:00:01Z'), content: '[ENGINE] Started', level: 'info' as const },
    ];
    useEngineStore.setState({ logs: sampleLogs });

    function Harness() {
      const logs = useEngineStore((s) => s.logs);
      const clearLogs = useEngineStore((s) => s.clearLogs);
      return <LogViewer logs={logs} onClear={clearLogs} />;
    }

    render(<Harness />);
    expect(screen.getByText('Ready')).toBeTruthy();
    expect(screen.getByText('Started')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: translations.en.copyLogs }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
    const copiedText = (writeText.mock.calls as unknown[][])[0][0] as string;
    expect(copiedText).toContain('[DNS] Ready');
    expect(copiedText).toContain('[ENGINE] Started');
    expect(screen.getByRole('button', { name: translations.en.copied })).toBeTruthy();

    await user.click(screen.getByRole('button', { name: translations.en.clear }));
    expect(useEngineStore.getState().logs).toHaveLength(0);
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('clear_recent_logs')).toHaveLength(1);
    });
  });
});

describe('FeedbackView support bundle export', () => {
  it('saves a redacted support bundle and shows success toast, and shows error toast on failure', async () => {
    const user = userEvent.setup();
    mockIpc.registerHandler('export_support_bundle', () => ({
      fileName: 'vane-support-bundle.json',
      logCount: 4,
      hasCrashReport: false,
    }));

    render(<FeedbackView />);
    await user.click(screen.getByRole('button', { name: translations.en.exportSupportBundle }));

    await waitFor(() => {
      expect(mockSave).toHaveBeenCalledTimes(1);
      expect(mockIpc.getCallsForCommand('export_support_bundle')).toHaveLength(1);
    });
    expect(mockIpc.getCallsForCommand('export_support_bundle')[0].payload).toEqual({
      filePath: '/tmp/vane-support-bundle.json',
    });
    expect(screen.getByText(`${translations.en.supportBundleSuccess}: vane-support-bundle.json`)).toBeTruthy();

    mockIpc.registerError('export_support_bundle', 'Permission denied');
    await user.click(screen.getByRole('button', { name: translations.en.exportSupportBundle }));
    await waitFor(() => {
      expect(screen.getByText(`${translations.en.supportBundleError}: Permission denied`)).toBeTruthy();
    });
  });
});
