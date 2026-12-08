import { describe, expect, it } from 'vitest';
import {
  compareMaturity,
  CSF_FUNCTION_LABELS,
  CSF_FUNCTIONS,
  levelFromPercent,
  MATURITY_LEVEL_LABELS,
  MATURITY_QUESTIONS,
  maturityAssessmentCreateSchema,
  maturityLevelLabel,
  maturityQuestionsOf,
  maturityScores,
  maturitySuggestions,
} from './maturity.js';

const allAt = (level: number) => MATURITY_QUESTIONS.map((question) => ({ questionId: question.id, level }));

describe('questionário de maturidade (NIST CSF 2.0)', () => {
  it('as seis funções, em português, na ordem do CSF 2.0', () => {
    expect(CSF_FUNCTIONS.map((fn) => CSF_FUNCTION_LABELS[fn])).toEqual([
      'Governar',
      'Identificar',
      'Proteger',
      'Detectar',
      'Responder',
      'Recuperar',
    ]);
    expect(MATURITY_LEVEL_LABELS[0]).toBe('Inexistente');
    expect(MATURITY_LEVEL_LABELS[5]).toBe('Otimizado');
  });

  it('de 3 a 5 perguntas por função, com id único e um critério curto para cada nível de 0 a 5', () => {
    for (const fn of CSF_FUNCTIONS) {
      const questions = maturityQuestionsOf(fn);
      expect(questions.length, fn).toBeGreaterThanOrEqual(3);
      expect(questions.length, fn).toBeLessThanOrEqual(5);
    }
    const ids = MATURITY_QUESTIONS.map((question) => question.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const question of MATURITY_QUESTIONS) {
      expect(question.text.endsWith('?'), question.id).toBe(true);
      expect(question.text.length, question.id).toBeLessThanOrEqual(120);
      expect(question.criteria).toHaveLength(6);
      for (const criterion of question.criteria) {
        expect(criterion.length, `${question.id}: ${criterion}`).toBeLessThanOrEqual(80);
        expect(criterion.trim(), question.id).not.toBe('');
      }
      expect(new Set(question.criteria).size, question.id).toBe(6);
    }
  });

  it('o envio responde todas as perguntas, uma vez cada, com nível de 0 a 5', () => {
    expect(maturityAssessmentCreateSchema.safeParse({ answers: allAt(3) }).success).toBe(true);
    expect(maturityAssessmentCreateSchema.safeParse({ answers: allAt(3).slice(1) }).success).toBe(false);
    const repeated = allAt(2);
    repeated[1] = { questionId: repeated[0]?.questionId ?? '', level: 2 };
    expect(maturityAssessmentCreateSchema.safeParse({ answers: repeated }).success).toBe(false);
    expect(maturityAssessmentCreateSchema.safeParse({ answers: allAt(6) }).success).toBe(false);
    const unknown = allAt(1);
    unknown[0] = { questionId: 'xx-9', level: 1 };
    expect(maturityAssessmentCreateSchema.safeParse({ answers: unknown }).success).toBe(false);
  });
});

describe('nota por função', () => {
  it('é a média dos níveis da função, com uma casa; a geral, a média das funções', () => {
    const answers = allAt(0).map((answer) => ({
      ...answer,
      level:
        answer.questionId === 'gv-1'
          ? 4
          : answer.questionId === 'gv-2'
            ? 3
            : answer.questionId.startsWith('de-')
              ? 5
              : 1,
    }));
    const { scores, overall } = maturityScores(answers);
    expect(scores.map((item) => item.function)).toEqual([...CSF_FUNCTIONS]);
    // Governar: (4 + 3 + 1 + 1) / 4 = 2,25 → 2,3.
    expect(scores.find((item) => item.function === 'govern')?.score).toBe(2.3);
    expect(scores.find((item) => item.function === 'detect')?.score).toBe(5);
    expect(scores.find((item) => item.function === 'recover')?.score).toBe(1);
    // (2,3 + 1 + 1 + 5 + 1 + 1) / 6 = 1,88 → 1,9.
    expect(overall).toBe(1.9);
  });

  it('sem resposta (outra versão do questionário), a função fica em 0', () => {
    const { scores, overall } = maturityScores([{ questionId: 'gv-1', level: 5 }]);
    expect(scores.find((item) => item.function === 'govern')?.score).toBe(5);
    expect(scores.find((item) => item.function === 'identify')?.score).toBe(0);
    expect(overall).toBe(0.8);
  });

  it('o rótulo do nível mais próximo da nota', () => {
    expect(maturityLevelLabel(0)).toBe('Inexistente');
    expect(maturityLevelLabel(2.6)).toBe('Definido');
    expect(maturityLevelLabel(5)).toBe('Otimizado');
  });

  it('compara função por função com a avaliação anterior', () => {
    const before = maturityScores(allAt(1));
    const after = maturityScores(allAt(2));
    const comparison = compareMaturity(after, before);
    expect(comparison).toHaveLength(6);
    expect(comparison.every((item) => item.delta === 1 && item.previous === 1 && item.current === 2)).toBe(
      true,
    );
    expect(compareMaturity(after, null).every((item) => item.delta === null && item.previous === null)).toBe(
      true,
    );
  });
});

describe('sugestões do que o produto já sabe', () => {
  it('percentual em nível, sem nunca sugerir o 5', () => {
    expect([0, 10, 30, 60, 90, 100].map(levelFromPercent)).toEqual([0, 1, 2, 3, 4, 4]);
    expect(levelFromPercent(Number.NaN)).toBe(0);
  });

  it('a postura sugere o padrão de configuração; a cobertura do MITRE, a revisão das detecções', () => {
    expect(maturitySuggestions({ postureScore: 72, coveredTactics: 9, totalTactics: 14 })).toEqual([
      { questionId: 'pr-2', level: 3, basis: 'Postura cloud: 72 de 100' },
      { questionId: 'de-3', level: 3, basis: 'Cobertura de detecção: 9 de 14 táticas do MITRE' },
    ]);
    expect(maturitySuggestions({ postureScore: null, coveredTactics: null, totalTactics: 14 })).toEqual([]);
    for (const suggestion of maturitySuggestions({ postureScore: 50, coveredTactics: 1, totalTactics: 14 })) {
      expect(MATURITY_QUESTIONS.some((question) => question.id === suggestion.questionId)).toBe(true);
    }
  });
});
