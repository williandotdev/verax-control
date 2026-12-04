import { describe, expect, it } from 'vitest';
import { isSharedNetwork, networkTypeOf } from './network-type.js';

describe('networkTypeOf', () => {
  it('a lista curta vale antes do nome', () => {
    expect(networkTypeOf(16509, 'Amazon.com, Inc.')).toBe('hosting');
    expect(networkTypeOf(15169, null)).toBe('hosting');
    expect(networkTypeOf(26615, 'AS26615 - TIM S/A')).toBe('mobile');
    expect(networkTypeOf(28573, 'Claro NXT Telecomunicacoes Ltda')).toBe('residential');
    // O nome diria residencial; a lista diz nuvem.
    expect(networkTypeOf(13335, 'Cloudflare Telecom')).toBe('hosting');
  });

  it.each<[string, string]>([
    ['Tyna Host - Datacenter no Brasil', 'hosting'],
    ['Exemplo Cloud Servers Ltda', 'hosting'],
    ['ACME VPS', 'hosting'],
    ['Hospedagem Exemplo', 'hosting'],
    ['Exemplo Mobile Telecom', 'mobile'],
    ['Operadora Móvel Exemplo', 'mobile'],
    ['Exemplo Wireless Inc', 'mobile'],
    ['AS273554 - ULTRA FIBRA TELECOM LTDA', 'residential'],
    ['Exemplo Telecomunicações Ltda', 'residential'],
    ['Provedor Exemplo', 'residential'],
    ['Exemplo Broadband', 'residential'],
    ['Stiftung Erneuerbare Freiheit', 'unknown'],
    ['Universo Online S.A.', 'unknown'],
    // Palavra inteira: "hostname" e "Ghost" não são hospedagem.
    ['Ghostname Industries', 'unknown'],
  ])('pelo nome: %s é %s', (org, expected) => {
    expect(networkTypeOf(64_512, org)).toBe(expected);
  });

  it('sem nome e fora da lista, não sabe', () => {
    expect(networkTypeOf(64_512, null)).toBe('unknown');
  });

  it('residencial e móvel podem ser compartilhados (CGNAT); nuvem e desconhecido, não', () => {
    expect(isSharedNetwork('residential')).toBe(true);
    expect(isSharedNetwork('mobile')).toBe(true);
    expect(isSharedNetwork('hosting')).toBe(false);
    expect(isSharedNetwork('unknown')).toBe(false);
  });
});
