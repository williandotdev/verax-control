import { describe, expect, it } from 'vitest';
import {
  COVERAGE_SUGGESTION_KEY_PATTERN,
  coverageByTactic,
  coverageRequestSchema,
  coverageSituation,
  scenarioTactics,
} from './detection-coverage.js';
import { MITRE_TACTICS, MITRE_TECHNIQUE_TACTICS, mitreTacticsOf, mitreTacticsOfTechnique } from './mitre.js';

describe('táticas pela técnica (MITRE ATT&CK)', () => {
  it('a técnica e a subtécnica dão as táticas da matriz, na ordem da cadeia de ataque', () => {
    expect(mitreTacticsOfTechnique('T1110')).toEqual(['Credential Access']);
    expect(mitreTacticsOfTechnique('T1110.001')).toEqual(['Credential Access']);
    expect(mitreTacticsOfTechnique('T1190')).toEqual(['Initial Access']);
    expect(mitreTacticsOfTechnique('T1499.002')).toEqual(['Impact']);
    expect(mitreTacticsOfTechnique('T1078.004')).toEqual([
      'Initial Access',
      'Persistence',
      'Privilege Escalation',
      'Defense Evasion',
    ]);
    expect(mitreTacticsOfTechnique('T1595.003')).toEqual(['Reconnaissance']);
  });

  it('fora do padrão, nula ou fora da tabela: nenhuma tática (nada inventado)', () => {
    expect(mitreTacticsOfTechnique(null)).toEqual([]);
    expect(mitreTacticsOfTechnique('T110')).toEqual([]);
    expect(mitreTacticsOfTechnique('t1110')).toEqual([]);
    // Descontinuada (AppleScript): saiu da matriz.
    expect(mitreTacticsOfTechnique('T1155')).toEqual([]);
  });

  it('a tabela só tem técnicas-mãe válidas e táticas da matriz', () => {
    const names = new Set<string>(MITRE_TACTICS.map((tactic) => tactic.name));
    for (const [technique, tactics] of Object.entries(MITRE_TECHNIQUE_TACTICS)) {
      expect(technique).toMatch(/^T\d{4}$/);
      expect(tactics.length, technique).toBeGreaterThan(0);
      for (const tactic of tactics) expect(names.has(tactic), technique).toBe(true);
    }
  });

  it('junta as táticas dadas com as das técnicas, sem repetir', () => {
    expect(mitreTacticsOf(['T1110', 'T1595'], ['Credential Access'])).toEqual([
      'Reconnaissance',
      'Credential Access',
    ]);
    expect(scenarioTactics({ tactics: [], techniques: ['T1562.008'] })).toEqual(['Defense Evasion']);
  });
});

describe('situação do cenário para o cliente', () => {
  it('sem fonte ligada precisa de fonte; com fonte, ativo se homologado e em teste se não', () => {
    expect(coverageSituation('homologado', [{ state: 'missing' }, { state: 'problem' }])).toBe(
      'needs_source',
    );
    expect(coverageSituation('em_teste', [{ state: 'missing' }])).toBe('needs_source');
    expect(coverageSituation('homologado', [{ state: 'missing' }, { state: 'collecting' }])).toBe('active');
    // A fonte calma (ligada, sem dado ainda) já conta: o GuardDuty sem achado não "precisa de fonte".
    expect(coverageSituation('homologado', [{ state: 'pending' }])).toBe('active');
    expect(coverageSituation('em_teste', [{ state: 'collecting' }])).toBe('testing');
    expect(coverageSituation('aposentado', [{ state: 'collecting' }])).toBe('retired');
  });
});

describe('cobertura por tática', () => {
  it('conta os cenários por situação e as regras exclusivas pela técnica, nas 14 táticas', () => {
    const tactics = coverageByTactic(
      [
        {
          situation: 'testing',
          perCustomer: false,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
        {
          situation: 'needs_source',
          perCustomer: false,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110.001'] },
        },
        {
          situation: 'active',
          perCustomer: false,
          mitre: { tactics: ['Reconnaissance'], techniques: ['T1595'] },
        },
        {
          situation: 'retired',
          perCustomer: false,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
        // O detector das regras do cliente conta pelas regras, não como cenário.
        {
          situation: 'testing',
          perCustomer: true,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
      ],
      ['T1499.002', null, 'T1110'],
    );
    expect(tactics).toHaveLength(14);
    const of = (name: string) => tactics.find((tactic) => tactic.tactic === name);
    expect(of('Credential Access')).toEqual({
      tactic: 'Credential Access',
      techniques: ['T1110', 'T1110.001'],
      active: 0,
      testing: 1,
      needsSource: 1,
      customRules: 1,
    });
    expect(of('Reconnaissance')?.active).toBe(1);
    expect(of('Impact')).toMatchObject({ customRules: 1, techniques: ['T1499.002'] });
    expect(of('Exfiltration')).toMatchObject({ active: 0, testing: 0, needsSource: 0, customRules: 0 });
  });
});

describe('chave da sugestão', () => {
  it('aceita as formas conhecidas e recusa o resto', () => {
    for (const key of [
      'source:cloudtrail',
      'route:/api/login',
      'ioc-list:018f2c1e-0000-7000-8000-000000000001',
      'ioc-rule',
      'testing',
    ]) {
      expect(COVERAGE_SUGGESTION_KEY_PATTERN.test(key), key).toBe(true);
      expect(coverageRequestSchema.safeParse({ key }).success, key).toBe(true);
    }
    for (const key of ['source:', 'route:api', 'route:/a b', 'ioc-list:x', 'outra', 'testing\n']) {
      expect(coverageRequestSchema.safeParse({ key }).success, key).toBe(false);
    }
  });
});
