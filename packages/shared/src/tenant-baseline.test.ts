import { describe, expect, it } from 'vitest';
import { findingAssessmentSchema, SEVERITY_SIGNALS } from './finding-triage.js';
import { NOVELTY_KINDS, NOVELTY_SIGNAL, noveltyOf, noveltySchema } from './tenant-baseline.js';

describe('novidade para o cliente (linha de base)', () => {
  it('cada novidade é um motivo da severidade', () => {
    for (const kind of NOVELTY_KINDS) expect(SEVERITY_SIGNALS).toContain(NOVELTY_SIGNAL[kind]);
  });

  it('sai dos motivos, na ordem fixa, sem repetir; o volume não é novidade', () => {
    expect(
      noveltyOf([
        { code: 'first_seen_user' },
        { code: 'waf_blocked' },
        { code: 'first_seen_country' },
        { code: 'first_seen_user' },
        { code: 'volume_above_baseline' },
      ]),
    ).toEqual(['country', 'user']);
    expect(noveltyOf([{ code: 'volume_above_baseline' }])).toBeNull();
    expect(noveltyOf([])).toBeNull();
  });

  it('o schema recusa lista vazia, repetida ou com tipo desconhecido', () => {
    expect(noveltySchema.safeParse(['country', 'agent']).success).toBe(true);
    expect(noveltySchema.safeParse([]).success).toBe(false);
    expect(noveltySchema.safeParse(['country', 'country']).success).toBe(false);
    expect(noveltySchema.safeParse(['city']).success).toBe(false);
  });

  it('a avaliação aceita o campo ou a falta dele (o nó de antes)', () => {
    const base = { severity: 'high', baseSeverity: 'medium', reasons: [], closeReason: null } as const;
    expect(findingAssessmentSchema.safeParse(base).success).toBe(true);
    expect(findingAssessmentSchema.safeParse({ ...base, novelty: ['network'] }).success).toBe(true);
    expect(findingAssessmentSchema.safeParse({ ...base, novelty: [] }).success).toBe(false);
  });
});
