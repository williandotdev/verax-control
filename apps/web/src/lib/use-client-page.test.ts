import { describe, expect, it } from 'vitest';
import { PAGE_SIZE_OPTIONS, pageSizeFrom, withPaging } from './use-client-page';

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

describe('página e tamanho na URL', () => {
  it('passar de página mantém o tamanho escolhido e o resto do endereço', () => {
    const next = withPaging(new URLSearchParams({ por_pagina: '50', usuario: 'x' }), { page: 3 });
    expect(next.get('pagina')).toBe('3');
    expect(next.get('por_pagina')).toBe('50');
    expect(next.get('usuario')).toBe('x');
  });

  it('trocar o tamanho volta à primeira página', () => {
    const next = withPaging(new URLSearchParams({ pagina: '4', por_pagina: '10' }), { pageSize: 100 });
    expect(next.get('por_pagina')).toBe('100');
    expect(next.has('pagina')).toBe(false);
  });
});
