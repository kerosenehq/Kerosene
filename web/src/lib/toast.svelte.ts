// Short messages at the bottom of the screen, with an optional action.

export interface Toast {
  id: number;
  text: string;
  error?: boolean;
  action?: { label: string; run: () => void };
}

let next = 1;

class Toasts {
  items = $state<Toast[]>([]);

  show(text: string, opts: { error?: boolean; action?: Toast['action']; ms?: number } = {}): void {
    const t: Toast = { id: next++, text, error: opts.error, action: opts.action };
    this.items = [...this.items.slice(-2), t];
    setTimeout(() => this.dismiss(t.id), opts.ms ?? (opts.action ? 7000 : 4000));
  }

  error(e: unknown): void {
    this.show(e instanceof Error ? e.message : String(e), { error: true });
  }

  dismiss(id: number): void {
    this.items = this.items.filter((t) => t.id !== id);
  }
}

export const toasts = new Toasts();
