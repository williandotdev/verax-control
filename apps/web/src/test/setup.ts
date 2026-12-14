import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

// As telas esperam a sessão e os dados antes de desenhar. Com as suítes da API e do painel rodando juntas (pre-push e
// CI), 1 s de espera padrão às vezes não basta; 3 s cobre a carga sem esconder uma tela que nunca chega.
configure({ asyncUtilTimeout: 3_000 });

// O jsdom não implementa matchMedia; os testes de tema controlam a resposta por esta variável.
let prefersDark = false;
export function setPrefersDark(value: boolean): void {
  prefersDark = value;
}

Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn((query: string) => ({
    matches: query.includes('dark') ? prefersDark : false,
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});

// O jsdom também não implementa a rolagem até um elemento.
Element.prototype.scrollIntoView = vi.fn();

// Limpa a aba depois do cleanup, e não antes: ao desmontar, o React ainda roda o efeito pendente da tela (as conversas
// com a IA se gravam no sessionStorage), e uma limpeza anterior deixaria a conversa para o teste seguinte.
afterEach(() => {
  cleanup();
  window.sessionStorage.clear();
  window.localStorage.clear();
  delete document.documentElement.dataset['theme'];
  prefersDark = false;
});
