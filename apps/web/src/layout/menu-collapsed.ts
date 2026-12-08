import { useState } from 'react';

const STORAGE_KEY = 'verax:menu';

/**
 * Menu lateral aberto ou recolhido (o trilho só com os ícones), lembrado neste navegador. Vale no computador; no celular
 * o menu é uma gaveta e abre sempre inteiro. Sem escolha guardada, começa no trilho de ícones (a linha "vidro" de
 * 07/12/2026); a escolha de cada pessoa vale sobre o padrão. Sem armazenamento (janela privada, bloqueio), o padrão.
 */
export function useMenuCollapsed(): [boolean, (collapsed: boolean) => void] {
  const [collapsed, setState] = useState(() => {
    try {
      const stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored === 'aberto') return false;
    } catch {
      // Sem armazenamento: o padrão.
    }
    return true;
  });
  const set = (next: boolean) => {
    setState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next ? 'recolhido' : 'aberto');
    } catch {
      // Sem armazenamento, a escolha vale até recarregar a página.
    }
  };
  return [collapsed, set];
}
