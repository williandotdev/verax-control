import { describe, expect, it } from 'vitest';
import { readThemePreference } from './theme';

describe('tema do console', () => {
  it('sem escolha guardada, abre no claro', () => {
    expect(readThemePreference()).toBe('light');
  });

  it('a escolha guardada volta, inclusive "Sistema"; um valor desconhecido vale como o claro', () => {
    window.localStorage.setItem('verax.console.theme', 'system');
    expect(readThemePreference()).toBe('system');
    window.localStorage.setItem('verax.console.theme', 'dark');
    expect(readThemePreference()).toBe('dark');
    window.localStorage.setItem('verax.console.theme', 'outro');
    expect(readThemePreference()).toBe('light');
  });
});
