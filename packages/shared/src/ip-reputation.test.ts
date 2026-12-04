import { describe, expect, it } from 'vitest';
import { findingAssessmentSchema } from './finding-triage.js';
import { ipReputationSchema } from './ip-reputation.js';

const REPUTATION = {
  lists: ['spamhaus_drop', 'tor_exit'],
  asn: 64_500,
  org: 'Hospedagem Exemplo Ltda',
  network: 'hosting',
  sharedIpPossible: false,
  asOf: '2026-12-03T12:00:00.000Z',
};

describe('ipReputationSchema', () => {
  it('aceita a reputação completa e a sem ASN', () => {
    expect(ipReputationSchema.parse(REPUTATION)).toEqual(REPUTATION);
    expect(ipReputationSchema.safeParse({ ...REPUTATION, asn: null, org: null }).success).toBe(true);
  });

  it.each<[string, unknown]>([
    ['lista desconhecida', { ...REPUTATION, lists: ['firehol_level1'] }],
    ['tipo de rede desconhecido', { ...REPUTATION, network: 'vpn' }],
    ['ASN zero', { ...REPUTATION, asn: 0 }],
    ['ASN acima de 32 bits', { ...REPUTATION, asn: 2 ** 32 }],
    ['nome vazio', { ...REPUTATION, org: '' }],
    ['nome longo demais', { ...REPUTATION, org: 'x'.repeat(129) }],
    ['data que não é ISO', { ...REPUTATION, asOf: '03/12/2026' }],
    ['campo a mais', { ...REPUTATION, ip: '192.0.2.1' }],
  ])('recusa: %s', (_name, value) => {
    expect(ipReputationSchema.safeParse(value).success).toBe(false);
  });
});

describe('findingAssessmentSchema com a reputação', () => {
  const assessment = { severity: 'high', baseSeverity: 'high', reasons: [], closeReason: null };

  it('a reputação é opcional (o nó de antes não a manda)', () => {
    expect(findingAssessmentSchema.safeParse(assessment).success).toBe(true);
    expect(findingAssessmentSchema.safeParse({ ...assessment, reputation: REPUTATION }).success).toBe(true);
    expect(findingAssessmentSchema.safeParse({ ...assessment, reputation: null }).success).toBe(false);
  });

  it('os motivos novos da reputação são da lista fechada', () => {
    for (const code of ['ip_blocklisted', 'ip_tor', 'ip_shared']) {
      const reasons = [{ code, direction: 'info', text: 'Texto.' }];
      expect(findingAssessmentSchema.safeParse({ ...assessment, reasons }).success).toBe(true);
    }
  });
});
