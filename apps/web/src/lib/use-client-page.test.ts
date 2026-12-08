import { describe, expect, it } from 'vitest';
import { PAGE_SIZE_OPTIONS, pageSizeFrom } from './use-client-page';

describe('tamanho da página na URL', () => {
  it('lê o tamanho escolhido entre os oferecidos', () => {
    for (const size of PAGE_SIZE_OPTIONS) {
      expect(pageSizeFrom(new URLSearchParams({ por_pagina: String(size) }), 20)).toBe(size);
    }
  });

  it('fora dos oferecidos (ou acima do máximo da API), o padrão da tela', () => {
    for (const value of ['', '0', '7', '101', '500', 'abc', '-25']) {
      expect(pageSizeFrom(new URLSearchParams({ por_pagina: value }), 20)).toBe(20);
    }
    expect(pageSizeFrom(new URLSearchParams(), 25)).toBe(25);
  });
});
