import { describe, expect, it } from 'vitest';
import {
  buildIncidentHistory,
  INCIDENT_HISTORY_MAX,
  incidentCommentCreateSchema,
  type IncidentEvent,
  incidentHistorySchema,
  type IncidentHistorySource,
  STORED_INCIDENT_EVENT_KINDS,
} from './incident-history.js';
import { INCIDENT_NOTE_MAX } from './incidents.js';

const ID = '018f2c1e-0000-7000-8000-0000000a0001';
const ANA = { id: 'u-ana', name: 'Ana Souza' };
const VERAX = { id: 'u-verax', name: 'Equipe Verax' };

const source = (change: Partial<IncidentHistorySource> = {}): IncidentHistorySource => ({
  id: ID,
  status: 'open',
  createdAt: '2026-12-08T10:00:00.000Z',
  createdBy: ANA,
  resolvedAt: null,
  guidance: null,
  ...change,
});

let sequence = 0;
const event = (change: Partial<IncidentEvent>): IncidentEvent => ({
  id: `018f2c1e-0000-7000-8000-${String((sequence += 1)).padStart(12, '0')}`,
  kind: 'comment',
  at: '2026-12-08T10:05:00.000Z',
  actor: ANA,
  changes: [],
  note: null,
  findingCount: null,
  bulk: false,
  derived: false,
  ...change,
});

describe('histórico do incidente', () => {
  it('o incidente de antes do histórico: a confirmação e a conclusão vêm dele, sem inventar quem concluiu', () => {
    const history = buildIncidentHistory(
      source({ status: 'resolved', resolvedAt: '2026-12-08T12:00:00.000Z' }),
      [],
      false,
    );
    expect(history.items.map((item) => [item.kind, item.actor?.name ?? null, item.derived])).toEqual([
      ['created', 'Ana Souza', true],
      ['resolved', null, true],
    ]);
    expect(history.resolution).toEqual({
      at: '2026-12-08T12:00:00.000Z',
      by: null,
      note: null,
      bulk: false,
    });
    expect(incidentHistorySchema.parse(history)).toEqual(history);
  });

  it('o incidente aberto de antes, sem quem confirmou (agrupamento automático): só a confirmação, sem conclusão', () => {
    const history = buildIncidentHistory(source({ createdBy: null }), [], false);
    expect(history.items).toEqual([
      expect.objectContaining({ kind: 'created', actor: null, derived: true, id: `created:${ID}` }),
    ]);
    expect(history.resolution).toBeNull();
  });

  it('os gravados em ordem, com a orientação da Verax no meio e a conclusão com a observação', () => {
    const stored = [
      event({ kind: 'created', at: '2026-12-08T10:00:00.000Z', findingCount: 2 }),
      event({ kind: 'comment', at: '2026-12-08T10:10:00.000Z', note: 'Chave desativada.' }),
      event({
        kind: 'resolved',
        at: '2026-12-08T11:00:00.000Z',
        changes: [{ field: 'status', from: 'investigating', to: 'resolved' }],
        note: 'Chave apagada e MFA ligado.',
      }),
    ];
    const history = buildIncidentHistory(
      source({
        status: 'resolved',
        resolvedAt: '2026-12-08T11:00:00.000Z',
        guidance: { at: '2026-12-08T10:30:00.000Z', note: 'Apaguem a chave.', by: VERAX },
      }),
      stored,
      false,
    );
    expect(history.items.map((item) => item.kind)).toEqual(['created', 'comment', 'guidance', 'resolved']);
    expect(history.items[2]).toMatchObject({ actor: VERAX, note: 'Apaguem a chave.', derived: false });
    expect(history.resolution).toEqual({
      at: '2026-12-08T11:00:00.000Z',
      by: ANA,
      note: 'Chave apagada e MFA ligado.',
      bulk: false,
    });
  });

  it('reaberto e concluído de novo: a conclusão vigente é a última; o reaberto não tem conclusão', () => {
    const first = event({ kind: 'resolved', at: '2026-12-08T11:00:00.000Z', note: 'Primeira.' });
    const reopened = event({ kind: 'reopened', at: '2026-12-08T11:30:00.000Z' });
    const second = event({ kind: 'resolved', at: '2026-12-08T12:00:00.000Z', note: 'Segunda.' });
    const open = buildIncidentHistory(source({ status: 'open' }), [first, reopened], false);
    expect(open.resolution).toBeNull();
    const again = buildIncidentHistory(
      source({ status: 'resolved', resolvedAt: second.at }),
      [first, reopened, second],
      false,
    );
    expect(again.resolution?.note).toBe('Segunda.');
    expect(again.items.filter((item) => item.derived).map((item) => item.kind)).toEqual(['created']);
  });

  it('concluído antes do histórico e reaberto depois: a conclusão de antes não volta inventada', () => {
    const reopened = event({ kind: 'reopened', at: '2026-12-08T11:30:00.000Z' });
    const history = buildIncidentHistory(source({ status: 'investigating' }), [reopened], false);
    expect(history.items.map((item) => item.kind)).toEqual(['created', 'reopened']);
  });

  it('a conclusão pelo desfazer da triagem em massa fica marcada, sem observação', () => {
    const history = buildIncidentHistory(
      source({ status: 'resolved', resolvedAt: '2026-12-08T11:00:00.000Z' }),
      [event({ kind: 'resolved', at: '2026-12-08T11:00:00.000Z', bulk: true })],
      false,
    );
    expect(history.resolution).toMatchObject({ bulk: true, note: null, by: ANA });
  });

  it('no mesmo instante, a confirmação vem antes dos alertas da triagem em massa', () => {
    const at = '2026-12-08T10:00:00.000Z';
    const history = buildIncidentHistory(
      source(),
      [
        event({ kind: 'findings_added', at, findingCount: 150, bulk: true }),
        event({ kind: 'created', at, findingCount: 50 }),
      ],
      false,
    );
    expect(history.items.map((item) => item.kind)).toEqual(['created', 'findings_added']);
  });

  it('com o corte, a confirmação de antes não é reconstituída e a orientação mais antiga que a janela fica fora', () => {
    const stored = [event({ at: '2026-12-08T11:00:00.000Z', note: 'Mais recente.' })];
    const history = buildIncidentHistory(
      source({ guidance: { at: '2026-12-08T10:30:00.000Z', note: 'Antiga.', by: VERAX } }),
      stored,
      true,
    );
    expect(history.items.map((item) => item.kind)).toEqual(['comment']);
    expect(history.truncated).toBe(true);
  });

  it('o contrato da resposta cabe o limite mais o que vem do incidente', () => {
    const many = Array.from({ length: INCIDENT_HISTORY_MAX }, (_, index) =>
      event({ at: new Date(Date.parse('2026-12-08T10:00:00.000Z') + index * 1000).toISOString(), note: 'x' }),
    );
    const history = buildIncidentHistory(
      source({
        status: 'resolved',
        resolvedAt: '2026-12-08T23:00:00.000Z',
        guidance: { at: '2026-12-08T10:00:01.000Z', note: 'y', by: VERAX },
      }),
      many,
      false,
    );
    expect(history.items).toHaveLength(INCIDENT_HISTORY_MAX + 3);
    expect(incidentHistorySchema.safeParse(history).success).toBe(true);
  });

  it('o comentário: texto não vazio, com quebra de linha, sem outro caractere de controle e até 2000', () => {
    expect(incidentCommentCreateSchema.parse({ body: '  Isolamos a instância.\n\tOk.  ' })).toEqual({
      body: 'Isolamos a instância.\n\tOk.',
    });
    expect(incidentCommentCreateSchema.safeParse({ body: '   ' }).success).toBe(false);
    expect(incidentCommentCreateSchema.safeParse({ body: 'a\u0007b' }).success).toBe(false);
    expect(incidentCommentCreateSchema.safeParse({ body: 'x'.repeat(INCIDENT_NOTE_MAX + 1) }).success).toBe(
      false,
    );
    expect(incidentCommentCreateSchema.safeParse({ body: 'x', tenantId: ID }).success).toBe(false);
  });

  it('a orientação é a única que não se grava na tabela', () => {
    expect(STORED_INCIDENT_EVENT_KINDS).not.toContain('guidance');
  });
});
