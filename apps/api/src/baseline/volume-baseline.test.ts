import { describe, expect, it } from 'vitest';
import type { FindingDraft } from '../alerts/finding-draft.js';
import type { WebEvidence } from '../weblogs/evidence.js';
import {
  expectedPerHour,
  historyHours,
  VOLUME_FACTOR,
  VOLUME_FLOOR_PER_HOUR,
  volumeQuestion,
  volumeSignal,
} from './volume-baseline.js';

function webDraft(ruleId: string, counters: Partial<WebEvidence['counters']>, minutes = 15): FindingDraft {
  const from = Date.parse('2026-12-03T10:00:00.000Z');
  return {
    tenantId: '00000000-0000-7000-8000-00000000000a',
    accountId: '111111111111',
    source: 'aws',
    sourceEventId: 'x',
    occurredAt: '2026-12-03T10:14:00.000Z',
    severity: 'medium',
    ruleId,
    ruleLevel: 7,
    title: 'Força bruta',
    logSource: 'alb',
    eventName: null,
    region: 'us-east-1',
    resource: 'alb:app/loja/0123456789abcdef',
    actorUser: null,
    actorType: null,
    accessKeyId: null,
    sourceIp: null,
    mitreTactics: [],
    mitreTechniques: [],
    evidence: {
      version: 1,
      ruleId,
      windowFrom: new Date(from).toISOString(),
      windowTo: new Date(from + minutes * 60_000).toISOString(),
      firstSeenAt: '2026-12-03T10:00:00.000Z',
      lastSeenAt: '2026-12-03T10:14:00.000Z',
      client: null,
      clientClass: null,
      host: null,
      route: null,
      routeKind: null,
      routeSemantics: null,
      counters: {
        requests: 0,
        blocked: 0,
        errors: 0,
        toolRequests: 0,
        probes: 0,
        distinctPaths: 0,
        attempts: 0,
        failures: 0,
        successes: 0,
        clients: 0,
        answered: 0,
        ...counters,
      },
      blockedPercent: 0,
      statuses: [],
      probeFamilies: [],
      routes: [],
      clients: [],
      userAgents: { families: [], sample: null },
      samples: [],
      pointers: [],
      truncated: false,
      notes: [],
    },
  };
}

describe('a pergunta do volume', () => {
  it('força bruta: as falhas da janela, por hora, contra `flagged`; a hora cheia do fim da janela', () => {
    expect(volumeQuestion(webDraft('990405', { failures: 30 }))).toEqual({
      loadBalancer: 'app/loja/0123456789abcdef',
      counter: 'flagged',
      perHour: 120,
      hour: new Date('2026-12-03T10:00:00.000Z'),
    });
    expect(volumeQuestion(webDraft('990407', { failures: 600 }, 60))).toMatchObject({
      perHour: 600,
      hour: new Date('2026-12-03T11:00:00.000Z'),
    });
  });

  it('enumeração: as requisições contra as respostas 4xx', () => {
    expect(volumeQuestion(webDraft('990404', { requests: 500 }))).toMatchObject({
      counter: 'clientErrors',
      perHour: 2000,
    });
  });

  it('outras regras, outra fonte ou sem evidência: nada', () => {
    expect(volumeQuestion(webDraft('990406', { failures: 30 }))).toBeNull();
    expect(volumeQuestion(webDraft('990403', { requests: 30 }))).toBeNull();
    const { evidence: _, ...bare } = webDraft('990405', { failures: 30 });
    expect(volumeQuestion(bare)).toBeNull();
    expect(volumeQuestion({ ...webDraft('990405', { failures: 30 }), resource: 'outro' })).toBeNull();
    expect(volumeQuestion({ ...webDraft('990405', { failures: 30 }), logSource: 'waf' })).toBeNull();
  });

  it('a janela menor que um intervalo conta como 5 minutos', () => {
    expect(volumeQuestion(webDraft('990405', { failures: 10 }, 0))?.perHour).toBe(120);
  });
});

describe('o normal deste cliente', () => {
  it('as 7 horas: a mesma hora em cada dia anterior', () => {
    const hours = historyHours(new Date('2026-12-08T10:00:00.000Z'));
    expect(hours.map((hour) => hour.toISOString())).toEqual([
      '2026-12-07T10:00:00.000Z',
      '2026-12-06T10:00:00.000Z',
      '2026-12-05T10:00:00.000Z',
      '2026-12-04T10:00:00.000Z',
      '2026-12-03T10:00:00.000Z',
      '2026-12-02T10:00:00.000Z',
      '2026-12-01T10:00:00.000Z',
    ]);
  });

  it('a mediana dos 7 dias, ou o mesmo dia da semana se for maior', () => {
    expect(expectedPerHour([10, 0, 30, 20, 5, 40, 1])).toBe(10);
    // Há 7 dias (o mesmo dia da semana) foi cheio: ele vale.
    expect(expectedPerHour([10, 0, 30, 20, 5, 40, 500])).toBe(500);
    expect(expectedPerHour([0, 0, 0, 0, 0, 0, 0])).toBe(0);
    expect(expectedPerHour([])).toBe(0);
  });
});

describe('o sinal do volume', () => {
  it(`sobe (fraco) com ${VOLUME_FACTOR} vezes o normal e o piso`, () => {
    expect(volumeSignal(500, 100, 1)).toMatchObject({
      code: 'volume_above_baseline',
      direction: 'up',
      strength: 'weak',
    });
    expect(volumeSignal(499, 100, 1)).toBeNull();
    expect(volumeSignal(500, 100, 1)?.text).toBe(
      'Volume acima do normal deste cliente: cerca de 500 por hora, e o normal neste horário nos últimos 7 dias é de até 100 por hora.',
    );
  });

  it('sem nada no horário, o piso decide', () => {
    expect(volumeSignal(VOLUME_FLOOR_PER_HOUR - 1, 0, 1)).toBeNull();
    expect(volumeSignal(VOLUME_FLOOR_PER_HOUR, 0, 1)?.text).toContain(
      'e nada disso neste horário nos últimos 7 dias.',
    );
  });

  it('o multiplicador do cliente vale para o piso, como nos limites das regras', () => {
    expect(volumeSignal(120, 0, 2)).not.toBeNull();
    expect(volumeSignal(119, 0, 2)).toBeNull();
    expect(volumeSignal(30, 0, 0.5)).not.toBeNull();
    expect(volumeSignal(29, 0, 0.5)).toBeNull();
    // 60 vezes 1,1 é 66, e não 67.
    expect(volumeSignal(66, 0, 1.1)).not.toBeNull();
    // Multiplicador fora do formato vale 1.
    expect(volumeSignal(60, 0, Number.NaN)).not.toBeNull();
  });
});
