import type { FindingSource, IpReputation } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { adjustSeverity } from '../alerts/severity-adjust.js';
import type { IpReputationTable } from './ip-reputation.js';
import { isAttackAlert, reputationSignals } from './reputation-signals.js';

const AS_OF = '2026-12-03T12:00:00.000Z';
const NOW = new Date('2026-12-04T00:00:00.000Z');

/** Uma tabela de mentira: a reputação de cada endereço e se está velha. */
function fakeTable(known: Record<string, Partial<IpReputation>>, stale = false): () => IpReputationTable {
  const table = {
    reputationOf: (ip: string): IpReputation | null => {
      const found = known[ip];
      if (found === undefined) return null;
      return {
        lists: [],
        asn: 64_512,
        org: 'Exemplo',
        network: 'unknown',
        sharedIpPossible: false,
        asOf: AS_OF,
        ...found,
      };
    },
    isStale: () => stale,
  };
  return () => table as unknown as IpReputationTable;
}

const TABLE = fakeTable({
  '198.18.0.1': { lists: ['spamhaus_drop'] },
  '198.18.0.2': { lists: ['tor_exit'] },
  '198.18.0.3': { network: 'mobile', sharedIpPossible: true },
  '198.18.0.4': { network: 'residential', sharedIpPossible: true, lists: ['tor_exit'] },
});

const draft = (sourceIp: string | null, logSource: FindingSource = 'waf', mitreTactics: string[] = []) => ({
  sourceIp,
  logSource,
  mitreTactics,
});

describe('isAttackAlert', () => {
  it('as fontes de tráfego são sempre ataque', () => {
    for (const source of ['waf', 'alb', 'cloudflare_waf', 'vpc_flow'] as const) {
      expect(isAttackAlert(draft(null, source))).toBe(true);
    }
  });

  it('nas outras, pelas táticas de entrada (nome ou ID do MITRE)', () => {
    expect(isAttackAlert(draft(null, 'cloudtrail'))).toBe(false);
    expect(isAttackAlert(draft(null, 'cloudtrail', ['Credential Access']))).toBe(true);
    expect(isAttackAlert(draft(null, 'guardduty', ['Initial Access']))).toBe(true);
    expect(isAttackAlert(draft(null, 'wazuh_agent', ['reconnaissance']))).toBe(true);
    expect(isAttackAlert(draft(null, 'gcp_audit', ['TA0006']))).toBe(true);
    expect(isAttackAlert(draft(null, 'cloudtrail', ['Persistence', 'Privilege Escalation']))).toBe(false);
  });
});

describe('reputationSignals', () => {
  it('DROP e Tor elevam, fracos, com a data da tabela', () => {
    expect(reputationSignals(draft('198.18.0.1'), NOW, TABLE)).toEqual([
      {
        code: 'ip_blocklisted',
        direction: 'up',
        strength: 'weak',
        text: 'O IP de origem está na lista Spamhaus DROP (redes sequestradas ou de operadores criminosos) de 03/12/2026.',
      },
    ]);
    expect(reputationSignals(draft('198.18.0.2', 'alb'), NOW, TABLE)).toEqual([
      expect.objectContaining({ code: 'ip_tor', direction: 'up', strength: 'weak' }),
    ]);
  });

  it('operadora móvel ou residencial só informa', () => {
    expect(reputationSignals(draft('198.18.0.3'), NOW, TABLE)).toEqual([
      {
        code: 'ip_shared',
        direction: 'info',
        strength: 'weak',
        text: 'O IP de origem é de operadora móvel: pode ser compartilhado por muitas pessoas (CGNAT), e bloqueá-lo pode atingir outros usuários.',
      },
    ]);
    expect(reputationSignals(draft('198.18.0.4'), NOW, TABLE).map(({ code }) => code)).toEqual([
      'ip_tor',
      'ip_shared',
    ]);
  });

  it('fora de alerta de ataque, sem IP, sem tabela ou sem reputação, nenhum', () => {
    expect(reputationSignals(draft('198.18.0.1', 'cloudtrail'), NOW, TABLE)).toEqual([]);
    expect(reputationSignals(draft(null), NOW, TABLE)).toEqual([]);
    expect(reputationSignals(draft('198.18.0.1'), NOW, () => null)).toEqual([]);
    expect(reputationSignals(draft('198.18.0.9'), NOW, TABLE)).toEqual([]);
  });

  it('com a tabela velha, as listas não dão sinal; o IP compartilhado continua informando', () => {
    const stale = fakeTable(
      { '198.18.0.4': { network: 'residential', sharedIpPossible: true, lists: ['tor_exit'] } },
      true,
    );
    expect(reputationSignals(draft('198.18.0.4'), NOW, stale).map(({ code }) => code)).toEqual(['ip_shared']);
  });

  it('nunca lança, nem se a tabela lança', () => {
    const broken = () => {
      throw new Error('quebrada');
    };
    expect(reputationSignals(draft('198.18.0.1'), NOW, broken)).toEqual([]);
  });

  it('no ajuste, o sinal fraco eleva no máximo até alto e não mexe no crítico', () => {
    const up = reputationSignals(draft('198.18.0.1'), NOW, TABLE);
    expect(adjustSeverity('medium', up, { logSource: 'waf' }).severity).toBe('high');
    expect(adjustSeverity('high', up, { logSource: 'waf' })).toMatchObject({
      severity: 'high',
      reasons: [expect.objectContaining({ code: 'ip_blocklisted', direction: 'info' })],
    });
    const shared = reputationSignals(draft('198.18.0.3'), NOW, TABLE);
    expect(adjustSeverity('medium', shared, { logSource: 'waf' })).toMatchObject({
      severity: 'medium',
      reasons: [expect.objectContaining({ code: 'ip_shared', direction: 'info' })],
    });
  });
});
