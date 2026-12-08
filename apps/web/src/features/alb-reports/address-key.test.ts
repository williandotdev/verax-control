import { describe, expect, it } from 'vitest';
import { addressKeyOf } from './address-key';

describe('addressKeyOf', () => {
  it('o IPv4 fica como veio', () => {
    expect(addressKeyOf('203.0.113.7')).toBe('203.0.113.7');
    expect(addressKeyOf(' 198.51.100.24 ')).toBe('198.51.100.24');
  });

  it('o IPv6 vira o /64, na forma do motor', () => {
    expect(addressKeyOf('2001:db8:0:1::abcd')).toBe('2001:db8:0:1::/64');
    expect(addressKeyOf('2001:0DB8:0000:0001:0000:0000:0000:0001')).toBe('2001:db8:0:1::/64');
    expect(addressKeyOf('2001:db8::1')).toBe('2001:db8::/64');
    expect(addressKeyOf('2001:db8:0:1::/64')).toBe('2001:db8:0:1::/64');
    expect(addressKeyOf('2001:db8::/64')).toBe('2001:db8::/64');
    expect(addressKeyOf('::ffff:203.0.113.7')).toBe('::/64');
  });

  it('o que não é endereço', () => {
    for (const text of ['', 'x', '999.1.1.1', '01.2.3.4', '203.0.113.0/24', '1::2::3', '12345::1', 'g::1']) {
      expect(addressKeyOf(text), text).toBeNull();
    }
  });
});
