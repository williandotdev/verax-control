import { describe, expect, it } from 'vitest';
import {
  criticalGuidanceSummaryQuerySchema,
  GUIDANCE_PERMISSION,
  incidentGuidanceListQuerySchema,
  guidanceDueAt,
  guidanceStatusOf,
  incidentGuidanceCreateSchema,
  summarizeCriticalGuidance,
} from './incident-guidance.js';
import { PERMISSIONS } from './permissions.js';

const HOUR = 3_600_000;
const brt = (local: string): string => new Date(`${local}-03:00`).toISOString();

const started = brt('2026-12-07T10:00:00');
const due = brt('2026-12-07T14:00:00');

describe('prazo de orientação do incidente crítico', () => {
  it('o prazo é de 4 horas úteis', () => {
    expect(guidanceDueAt(new Date(started)).toISOString()).toBe(due);
    expect(guidanceDueAt(new Date(brt('2026-12-04T16:00:00'))).toISOString()).toBe(
      brt('2026-12-07T11:00:00'),
    );
  });

  it('aguardando: o tempo útil que falta, e "vence em breve" na última hora útil', () => {
    const guidance = { startedAt: started, dueAt: due, doneAt: null };
    expect(guidanceStatusOf(guidance, new Date(brt('2026-12-07T11:00:00')))).toEqual({
      state: 'pending',
      businessMs: 3 * HOUR,
      tookBusinessMs: null,
    });
    expect(guidanceStatusOf(guidance, new Date(brt('2026-12-07T13:00:00'))).state).toBe('due_soon');
  });

  it('a última hora útil atravessa a noite', () => {
    const guidance = {
      startedAt: brt('2026-12-07T15:00:00'),
      dueAt: brt('2026-12-08T10:00:00'),
      doneAt: null,
    };
    const status = guidanceStatusOf(guidance, new Date(brt('2026-12-07T22:00:00')));
    expect(status).toEqual({ state: 'due_soon', businessMs: HOUR, tookBusinessMs: null });
  });

  it('vencido: o tempo útil de atraso', () => {
    const guidance = { startedAt: started, dueAt: due, doneAt: null };
    expect(guidanceStatusOf(guidance, new Date(brt('2026-12-08T10:00:00')))).toEqual({
      state: 'overdue',
      businessMs: 5 * HOUR,
      tookBusinessMs: null,
    });
  });

  it('cumprido no prazo e cumprido com atraso', () => {
    const met = guidanceStatusOf(
      { startedAt: started, dueAt: due, doneAt: brt('2026-12-07T11:30:00') },
      new Date(),
    );
    expect(met).toEqual({ state: 'met', businessMs: 0, tookBusinessMs: 1.5 * HOUR });
    const late = guidanceStatusOf(
      { startedAt: started, dueAt: due, doneAt: brt('2026-12-07T15:00:00') },
      new Date(),
    );
    expect(late).toEqual({ state: 'late', businessMs: HOUR, tookBusinessMs: 5 * HOUR });
  });

  it('a conta do período: total, cumpridos, atrasados, em andamento e o tempo médio', () => {
    const now = new Date(brt('2026-12-07T13:00:00'));
    const summary = summarizeCriticalGuidance(
      [
        { startedAt: started, dueAt: due, doneAt: brt('2026-12-07T11:00:00') },
        { startedAt: started, dueAt: due, doneAt: null },
        { startedAt: brt('2026-12-04T10:00:00'), dueAt: brt('2026-12-04T14:00:00'), doneAt: null },
        {
          startedAt: brt('2026-12-04T10:00:00'),
          dueAt: brt('2026-12-04T14:00:00'),
          doneAt: brt('2026-12-04T17:00:00'),
        },
      ],
      { from: brt('2026-12-01T00:00:00'), to: brt('2026-12-31T00:00:00') },
      now,
    );
    expect(summary).toMatchObject({ total: 4, met: 1, late: 2, open: 1, averageBusinessMs: 4 * HOUR });
    expect(
      summarizeCriticalGuidance([], { from: summary.from, to: summary.to }, now).averageBusinessMs,
    ).toBeNull();
  });

  it('a orientação é um texto curto obrigatório', () => {
    expect(incidentGuidanceCreateSchema.safeParse({ note: '   ' }).success).toBe(false);
    expect(incidentGuidanceCreateSchema.safeParse({ note: 'x'.repeat(1001) }).success).toBe(false);
    expect(incidentGuidanceCreateSchema.parse({ note: '  Desative a chave.  ' })).toEqual({
      note: 'Desative a chave.',
    });
  });

  it('o período do resumo: início antes do fim, até 400 dias', () => {
    const ok = { from: '2026-11-01T03:00:00.000Z', to: '2026-12-01T03:00:00.000Z' };
    expect(criticalGuidanceSummaryQuerySchema.safeParse(ok).success).toBe(true);
    expect(criticalGuidanceSummaryQuerySchema.safeParse({ from: ok.to, to: ok.from }).success).toBe(false);
    expect(
      criticalGuidanceSummaryQuerySchema.safeParse({ from: '2025-01-01T00:00:00.000Z', to: ok.to }).success,
    ).toBe(false);
  });
  it('só a equipe da Verax registra, sem permissão nova na matriz (diferença de versão)', () => {
    expect(PERMISSIONS[GUIDANCE_PERMISSION]).toEqual(['admin_verax']);
  });

  it('os prazos de uma página: de 1 a 100 ids, todos uuid', () => {
    const id = '018f2c1e-0000-7000-8000-0000000a0001';
    expect(incidentGuidanceListQuerySchema.parse({ ids: `${id},${id}` })).toEqual({ ids: [id, id] });
    expect(incidentGuidanceListQuerySchema.safeParse({ ids: 'nao-e-uuid' }).success).toBe(false);
    expect(incidentGuidanceListQuerySchema.safeParse({ ids: Array(101).fill(id).join(',') }).success).toBe(
      false,
    );
  });
});
