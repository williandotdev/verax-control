import { useCallback, useEffect, useState } from 'react';

export type ThemePreference = 'light' | 'dark' | 'system';
/** A mesma chave do `public/theme-init.js`, que aplica o tema antes da primeira pintura. */
const THEME_STORAGE = 'verax.console.theme';

function systemTheme(): 'light' | 'dark' {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/** Sem escolha guardada, o claro: é o padrão na abertura. "Sistema" fica guardado como escolha, como os outros dois. */
export function readThemePreference(): ThemePreference {
  const stored = window.localStorage.getItem(THEME_STORAGE);
  return stored === 'dark' || stored === 'system' ? stored : 'light';
}

export function applyTheme(preference: ThemePreference): void {
  document.documentElement.dataset['theme'] = preference === 'system' ? systemTheme() : preference;
}

/** Preferência de tema (claro, o padrão, escuro ou do sistema), guardada no navegador. Molde do painel. */
export function useTheme(): [ThemePreference, (next: ThemePreference) => void] {
  const [preference, setPreference] = useState<ThemePreference>(readThemePreference);

  useEffect(() => {
    applyTheme(preference);
    if (preference !== 'system') return undefined;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const follow = (): void => applyTheme('system');
    media.addEventListener('change', follow);
    return () => media.removeEventListener('change', follow);
  }, [preference]);

  const update = useCallback((next: ThemePreference) => {
    window.localStorage.setItem(THEME_STORAGE, next);
    setPreference(next);
  }, []);

  return [preference, update];
}
