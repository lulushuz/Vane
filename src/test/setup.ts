if (typeof window === 'undefined') {
  (globalThis as Record<string, unknown>).window = globalThis;
}
const win = window as unknown as Record<string, unknown>;
if (!win.__TAURI_INTERNALS__) {
  win.__TAURI_INTERNALS__ = {
    invoke: (cmd: string, args: unknown) =>
      (globalThis as unknown as { __mockIpc?: { handleInvoke: (c: string, a: unknown) => Promise<unknown> } })
        .__mockIpc?.handleInvoke(cmd, args) ?? Promise.resolve(null),
    plugins: {},
  };
}
