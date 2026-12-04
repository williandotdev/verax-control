import { describe, expect, it } from 'vitest';
import { parseIp } from '../weblogs/ip.js';
import {
  formatIpv6,
  hostCidrOf,
  normalizeFingerprint,
  normalizeWafCidr,
  singleAddressOf,
  valueContains,
} from './waf-values.js';

describe('valores das listas do WAF', () => {
  it.each([
    ['203.0.113.7/32', '203.0.113.7/32'],
    [' 203.0.113.7/32 ', '203.0.113.7/32'],
    // A AWS guarda a faixa como foi escrita: os bits de máquina vão a zero.
    ['192.0.2.1/24', '192.0.2.0/24'],
    ['2001:DB8:0:0::1/128', '2001:db8::1/128'],
    ['2001:db8:0:0:1:0:0:1/128', '2001:db8::1:0:0:1/128'],
    ['2001:db8::/32', '2001:db8::/32'],
    ['::/0', '::/0'],
    ['0.0.0.0/0', '0.0.0.0/0'],
  ])('normaliza %s', (text, expected) => {
    expect(normalizeWafCidr(text)).toBe(expected);
  });

  it.each([
    '203.0.113.7',
    '203.0.113.7/33',
    '2001:db8::/129',
    'abc/24',
    '::ffff:192.0.2.0/120',
    '',
    '/32',
    '1.2.3.4/x',
  ])('recusa o que não é faixa: %j', (text) => {
    expect(normalizeWafCidr(text)).toBeNull();
  });

  it('o IPv6 na forma curta do RFC 5952 (a maior sequência de zeros, a primeira no empate)', () => {
    expect(formatIpv6([0x20010db8, 0, 0, 1])).toBe('2001:db8::1');
    expect(formatIpv6([0x20010000, 0x00000001, 0, 1])).toBe('2001:0:0:1::1');
    expect(formatIpv6([0x20010db8, 0x00010001, 0x00010001, 0x00010001])).toBe('2001:db8:1:1:1:1:1:1');
    expect(formatIpv6([0, 0, 0, 0])).toBe('::');
  });

  it('o endereço único e o endereço do alerta como chave', () => {
    expect(singleAddressOf('203.0.113.7/32')).toBe('203.0.113.7');
    expect(singleAddressOf('2001:db8::1/128')).toBe('2001:db8::1');
    expect(singleAddressOf('203.0.113.0/24')).toBeNull();
    expect(hostCidrOf('203.0.113.7')).toBe('203.0.113.7/32');
    expect(hostCidrOf('::ffff:203.0.113.7')).toBe('203.0.113.7/32');
    expect(hostCidrOf('2001:DB8::0001')).toBe('2001:db8::1/128');
    expect(hostCidrOf('não é ip')).toBeNull();
  });

  it('a faixa contém o endereço, só da mesma versão', () => {
    const ip = parseIp('203.0.113.7');
    expect(ip).not.toBeNull();
    if (ip === null) return;
    expect(valueContains('203.0.113.0/24', ip)).toBe(true);
    expect(valueContains('203.0.113.7/32', ip)).toBe(true);
    expect(valueContains('203.0.114.0/24', ip)).toBe(false);
    expect(valueContains('2001:db8::/32', ip)).toBe(false);
  });

  it('JA4 e JA3 só no formato do tipo', () => {
    expect(normalizeFingerprint('ja4', 'T13D1516H2_8DAAF6152771_B186095E22B6')).toBe(
      't13d1516h2_8daaf6152771_b186095e22b6',
    );
    expect(normalizeFingerprint('ja4', 't13d1516h2_8daaf6152771')).toBeNull();
    expect(normalizeFingerprint('ja3', 'E7D705A3286E19EA42F587B344EE6865')).toBe(
      'e7d705a3286e19ea42f587b344ee6865',
    );
    expect(normalizeFingerprint('ja3', 'xyz')).toBeNull();
  });
});
