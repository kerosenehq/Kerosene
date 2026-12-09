// Theme state: follows prefers-color-scheme unless the user uses the theme button
// in the top bar, which stores 'light' or 'dark' in localStorage.

const KEY = 'kerosene.theme';

export type Theme = 'light' | 'dark';

function readStored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : null;
  } catch {
    return null;
  }
}

function systemTheme(): Theme {
  return typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function apply(next: Theme) {
  document.documentElement.dataset.theme = next;
}

class ThemeStore {
  current = $state<Theme>('light');
  private initialized = false;

  init() {
    if (this.initialized) return;
    this.initialized = true;
    const stored = readStored();
    this.current = stored ?? systemTheme();
    apply(this.current);
    if (typeof matchMedia === 'function') {
      const mql = matchMedia('(prefers-color-scheme: dark)');
      mql.addEventListener('change', (e) => {
        if (!readStored()) {
          this.current = e.matches ? 'dark' : 'light';
          apply(this.current);
        }
      });
    }
  }

  toggle() {
    const next: Theme = this.current === 'dark' ? 'light' : 'dark';
    this.current = next;
    apply(next);
    try {
      localStorage.setItem(KEY, next);
    } catch {
      /* private mode */
    }
  }

  set(next: Theme | null) {
    try {
      if (next === null) localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, next);
    } catch {
      /* private mode */
    }
    this.current = next ?? systemTheme();
    apply(this.current);
  }
}

export const theme = new ThemeStore();
