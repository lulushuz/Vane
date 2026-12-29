// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ConfirmDialog } from '../../components/ConfirmDialog/ConfirmDialog';
import { CustomSelect, type CustomSelectOption } from '../../components/CustomSelect/CustomSelect';
import { ErrorBoundary } from '../../components/ErrorBoundary';

afterEach(() => {
  cleanup();
});

describe('CustomSelect DOM interactions', () => {
  const options: CustomSelectOption<'alpha' | 'beta' | 'gamma'>[] = [
    { value: 'alpha', label: 'Alpha', description: 'First option' },
    { value: 'beta', label: 'Beta', disabled: true },
    { value: 'gamma', label: 'Gamma', description: 'Third option' },
  ];

  it('opens on click, renders options, selects an option, and closes', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      <CustomSelect
        value="alpha"
        options={options}
        onChange={onChange}
        ariaLabel="Mode selector"
      />,
    );

    const trigger = screen.getByRole('button', { name: 'Mode selector' });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');

    await user.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getAllByRole('option')).toHaveLength(3);

    await user.click(screen.getByRole('option', { name: /Gamma/ }));
    expect(onChange).toHaveBeenCalledWith('gamma');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });

  it('supports keyboard navigation, skips disabled options, and restores focus on Escape', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    render(
      <CustomSelect
        value="alpha"
        options={options}
        onChange={onChange}
        ariaLabel="Keyboard selector"
      />,
    );

    const trigger = screen.getByRole('button', { name: 'Keyboard selector' });
    trigger.focus();

    await user.keyboard('{ArrowDown}');
    expect(trigger.getAttribute('aria-expanded')).toBe('true');

    // Moves from alpha (0), skips disabled beta (1), lands on gamma (2).
    await user.keyboard('{ArrowDown}');
    await user.keyboard('{Enter}');
    expect(onChange).toHaveBeenCalledWith('gamma');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');

    await user.keyboard('{ArrowDown}');
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    await user.keyboard('{Escape}');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);
  });

  it('closes when clicking outside and stays closed when disabled', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();

    const { rerender } = render(
      <div>
        <button type="button">Outside</button>
        <CustomSelect
          value="alpha"
          options={options}
          onChange={onChange}
          ariaLabel="Outside selector"
        />
      </div>,
    );

    const trigger = screen.getByRole('button', { name: 'Outside selector' });
    await user.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');

    fireEvent.mouseDown(screen.getByRole('button', { name: 'Outside' }));
    expect(trigger.getAttribute('aria-expanded')).toBe('false');

    rerender(
      <div>
        <button type="button">Outside</button>
        <CustomSelect
          value="alpha"
          options={options}
          onChange={onChange}
          ariaLabel="Outside selector"
          disabled
        />
      </div>,
    );

    const disabledTrigger = screen.getByRole('button', { name: 'Outside selector' });
    expect((disabledTrigger as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(disabledTrigger);
    fireEvent.keyDown(disabledTrigger, { key: 'ArrowDown' });
    expect(disabledTrigger.getAttribute('aria-expanded')).toBe('false');
  });
});

describe('ConfirmDialog DOM interactions', () => {
  it('renders nothing when closed', () => {
    render(
      <ConfirmDialog
        open={false}
        title="Delete?"
        message="This cannot be undone."
        confirmLabel="Confirm"
        cancelLabel="Cancel"
        onConfirm={vi.fn()}
        onCancel={vi.fn()}
      />,
    );

    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('handles confirm, cancel, backdrop click, and Escape when open', async () => {
    const user = userEvent.setup();
    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    const { container } = render(
      <ConfirmDialog
        open
        title="Delete Preset"
        message="Are you sure?"
        confirmLabel="Delete"
        cancelLabel="Cancel"
        variant="danger"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />,
    );

    const dialog = screen.getByRole('dialog');
    expect(dialog.getAttribute('aria-modal')).toBe('true');
    expect(screen.getByText('Delete Preset')).toBeTruthy();
    expect(screen.getByText('Are you sure?')).toBeTruthy();

    await user.click(screen.getByRole('button', { name: 'Delete' }));
    expect(onConfirm).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);

    const backdrop = container.firstElementChild as HTMLElement;
    fireEvent.click(backdrop);
    expect(onCancel).toHaveBeenCalledTimes(2);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onCancel).toHaveBeenCalledTimes(3);
  });
});

describe('ErrorBoundary', () => {
  function ThrowingChild(): JSX.Element {
    throw new Error('Synthetic render failure');
  }

  it('renders children normally when no error is thrown', () => {
    render(
      <ErrorBoundary>
        <div>Healthy UI</div>
      </ErrorBoundary>,
    );

    expect(screen.getByText('Healthy UI')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('catches render errors and displays fallback alert with reload button', () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    render(
      <ErrorBoundary>
        <ThrowingChild />
      </ErrorBoundary>,
    );

    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('Synthetic render failure');
    expect(screen.getByRole('button', { name: /Reload|Yeniden Yükle/ })).toBeTruthy();
    expect(errorSpy).toHaveBeenCalled();

    errorSpy.mockRestore();
  });
});
