import { describe, expect, it } from 'vitest';
import {
  GENERATED_PUBLIC_SUBDOMAIN,
  generatePublicSubdomain,
  PUBLIC_SUBDOMAIN_ATTEMPTS,
  PUBLIC_SUBDOMAIN_LENGTH,
  PublicSubdomainExhaustedError,
  type RandomIndex,
  suggestPublicSubdomain,
} from './public-subdomain.js';
import { isReservableSlug } from './tenant.schema.js';

/** Sorteios fixos, em ordem (o resto da divisão pelo tamanho do alfabeto de cada posição). */
function sequence(values: readonly number[]): RandomIndex {
  let index = 0;
  return (max) => {
    const value = values[index % values.length] ?? 0;
    index += 1;
    return value % max;
  };
}

describe('generatePublicSubdomain', () => {
  it('8 caracteres, letra no começo, só minúsculas e dígitos: cabe na regra do subdomínio e fora dos reservados', () => {
    for (let round = 0; round < 2000; round += 1) {
      const value = generatePublicSubdomain();
      expect(value).toHaveLength(PUBLIC_SUBDOMAIN_LENGTH);
      expect(value).toMatch(GENERATED_PUBLIC_SUBDOMAIN);
      expect(isReservableSlug(value)).toBe(true);
      // Sem traço: nunca cai na exceção das posições 3 e 4 (`xn--`).
      expect(value.slice(2, 4)).not.toBe('--');
    }
  });

  it('os extremos do sorteio ainda dão um rótulo válido', () => {
    expect(generatePublicSubdomain(() => 0)).toBe('aaaaaaaa');
    expect(generatePublicSubdomain((max) => max - 1)).toBe('z9999999');
  });

  it('sorteado de verdade: sem repetição em 5.000 e com todas as letras no começo e todos os dígitos depois', () => {
    const values = Array.from({ length: 5000 }, () => generatePublicSubdomain());
    expect(new Set(values).size).toBe(values.length);
    const first = new Set(values.map((value) => value.charAt(0)));
    expect(first.size).toBe(26);
    const rest = new Set(values.flatMap((value) => [...value.slice(1)]));
    expect(rest.size).toBe(36);
  });
});

describe('suggestPublicSubdomain', () => {
  it('devolve o primeiro sorteio livre', async () => {
    const seen: string[] = [];
    const value = await suggestPublicSubdomain((candidate) => {
      seen.push(candidate);
      return true;
    });
    expect(seen).toEqual([value]);
  });

  it('sorteia de novo quando o rótulo já é de alguém (ou reservado), até achar um livre', async () => {
    // Os 8 primeiros sorteios dão o rótulo já tomado; os 8 seguintes, outro.
    const random = sequence([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const first = generatePublicSubdomain(sequence([1, 2, 3, 4, 5, 6, 7, 8]));
    const taken = new Set([first]);
    const seen: string[] = [];
    const value = await suggestPublicSubdomain((candidate) => {
      seen.push(candidate);
      return Promise.resolve(!taken.has(candidate));
    }, random);
    expect(seen[0]).toBe(first);
    expect(seen).toHaveLength(2);
    expect(value).toBe(seen[1]);
    expect(value).not.toBe(first);
  });

  it(`desiste depois de ${String(PUBLIC_SUBDOMAIN_ATTEMPTS)} sorteios ocupados`, async () => {
    let calls = 0;
    await expect(
      suggestPublicSubdomain(() => {
        calls += 1;
        return false;
      }),
    ).rejects.toBeInstanceOf(PublicSubdomainExhaustedError);
    expect(calls).toBe(PUBLIC_SUBDOMAIN_ATTEMPTS);
  });
});
