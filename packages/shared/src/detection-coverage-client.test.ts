import { describe, expect, it } from 'vitest';
import {
  COVERAGE_SUGGESTION_KEY_PATTERN,
  type CoverageScenario,
  type CoverageSourceState,
  coverageByTactic,
  coverageRequestSchema,
  coverageSituation,
  coverageSuggestions,
  isTacticCovered,
  routeGlobOfSuggestion,
  scenarioTactics,
} from './detection-coverage.js';
import { isDetectionRouteGlob } from './detection-rules.js';
import { FINDING_SOURCES, type FindingSource } from './findings.js';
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
  it('ativo é a fonte ligada, homologado ou em teste; sem fonte ligada, precisa de fonte', () => {
    expect(coverageSituation('homologado', [{ state: 'missing' }, { state: 'problem' }])).toBe(
      'needs_source',
    );
    expect(coverageSituation('em_teste', [{ state: 'missing' }])).toBe('needs_source');
    expect(coverageSituation('homologado', [{ state: 'missing' }, { state: 'collecting' }])).toBe('active');
    // A homologação vai à parte (no `state`): o caso em teste com a fonte coletando já está ativo.
    expect(coverageSituation('em_teste', [{ state: 'collecting' }])).toBe('active');
    // A fonte calma (ligada, sem dado ainda) já conta: o GuardDuty sem achado não "precisa de fonte".
    expect(coverageSituation('homologado', [{ state: 'pending' }])).toBe('active');
    expect(coverageSituation('aposentado', [{ state: 'collecting' }])).toBe('retired');
  });
});

describe('cobertura por tática', () => {
  it('conta os ativos e os que precisam de fonte à parte; as técnicas cobertas são só as do que roda', () => {
    const tactics = coverageByTactic(
      [
        {
          situation: 'active',
          perCustomer: false,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
        // Sem fonte, nada é detectado: conta como "precisa de fonte", e a técnica dele não entra.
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
          situation: 'needs_source',
          perCustomer: false,
          mitre: { tactics: ['Exfiltration'], techniques: ['T1537'] },
        },
        {
          situation: 'retired',
          perCustomer: false,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
        // O detector das regras do cliente conta pelas regras, não como cenário.
        {
          situation: 'active',
          perCustomer: true,
          mitre: { tactics: ['Credential Access'], techniques: ['T1110'] },
        },
      ],
      ['T1499.002', null, 'T1110.003'],
    );
    expect(tactics).toHaveLength(14);
    const of = (name: string) => tactics.find((tactic) => tactic.tactic === name);
    expect(of('Credential Access')).toEqual({
      tactic: 'Credential Access',
      techniques: ['T1110', 'T1110.003'],
      active: 1,
      needsSource: 1,
      customRules: 1,
    });
    expect(of('Reconnaissance')?.active).toBe(1);
    expect(of('Impact')).toMatchObject({ customRules: 1, techniques: ['T1499.002'] });
    // Só o que precisa de fonte: a tática não está coberta, e nenhuma técnica aparece.
    const exfiltration = of('Exfiltration');
    expect(exfiltration).toMatchObject({ active: 0, needsSource: 1, customRules: 0, techniques: [] });
    expect(exfiltration && isTacticCovered(exfiltration)).toBe(false);
    expect(tactics.filter(isTacticCovered).map((tactic) => tactic.tactic)).toEqual([
      'Reconnaissance',
      'Credential Access',
      'Impact',
    ]);
  });

  it('um cliente sem nenhuma fonte ligada não tem tática coberta', () => {
    const tactics = coverageByTactic(
      [
        {
          situation: 'needs_source',
          perCustomer: false,
          mitre: { tactics: ['Initial Access', 'Persistence'], techniques: ['T1078.004'] },
        },
      ],
      [],
    );
    expect(tactics.filter(isTacticCovered)).toEqual([]);
    expect(tactics.flatMap((tactic) => tactic.techniques)).toEqual([]);
  });
});

describe('sugestões', () => {
  const scenario = (
    id: string,
    sources: FindingSource[],
    states: ReadonlyMap<FindingSource, CoverageSourceState>,
    fields: Partial<CoverageScenario> = {},
  ): CoverageScenario => {
    const list = sources.map((source) => ({ source, state: states.get(source) ?? 'missing' }));
    return {
      id,
      title: id,
      goal: 'objetivo',
      expectedResponse: 'resposta',
      severity: 'high',
      providerDetection: false,
      quietExpected: false,
      mitre: { tactics: [], techniques: [] },
      state: 'em_teste',
      situation: coverageSituation('em_teste', list),
      sources: list,
      perCustomer: false,
      ...fields,
    };
  };
  const statesOf = (on: Partial<Record<FindingSource, CoverageSourceState>>) =>
    new Map<FindingSource, CoverageSourceState>(
      FINDING_SOURCES.map((source) => [source, on[source] ?? 'missing']),
    );
  const facts = (
    states: ReadonlyMap<FindingSource, CoverageSourceState>,
    verax: boolean,
    loginRoutes: string[] = [],
    covered: (route: string) => boolean = () => false,
  ) => ({
    scenarios: [
      scenario('SC-0001', ['cloudtrail'], states),
      scenario('SC-0002', ['inspector'], states),
      scenario('SC-0003', ['gcp_audit'], states),
      scenario('SC-0004', ['cloudflare_audit'], states),
      scenario('SC-0005', ['cloudflare_waf'], states),
      scenario('SC-0006', ['alb'], states),
    ],
    states,
    routeCovered: covered,
    iocRules: 1,
    iocLists: [],
    loginRoutes,
    requests: new Map<string, string>(),
    verax,
  });

  it('a fonte de outro provedor só para quem tem a conta (ou para a Verax), e o Cloudflare numa sugestão só', () => {
    const states = statesOf({ cloudtrail: 'collecting', alb: 'collecting' });
    const customer = coverageSuggestions(facts(states, false)).map((item) => item.key);
    expect(customer).toEqual(['source:inspector']);
    const verax = coverageSuggestions(facts(states, true));
    expect(verax.map((item) => item.key)).toEqual([
      'source:cloudflare_audit',
      'source:inspector',
      'source:gcp_audit',
      'testing',
    ]);
    expect(verax.find((item) => item.key === 'source:cloudflare_audit')?.scenarios).toEqual([
      'SC-0004',
      'SC-0005',
    ]);
    // Os casos ativos ainda em teste (o trabalho de homologar), só para a Verax.
    expect(verax.find((item) => item.key === 'testing')?.scenarios).toEqual(['SC-0001', 'SC-0006']);
    // A conta do Cloudflare existe, com a coleta parada: o cliente vê (é para arrumar).
    const broken = statesOf({ cloudflare_audit: 'problem', cloudflare_waf: 'problem' });
    expect(coverageSuggestions(facts(broken, false)).map((item) => item.key)).toContain(
      'source:cloudflare_audit',
    );
  });

  it('a rota de login sem regra, só com o ALB ligado, sem repetir e sem as já cobertas', () => {
    const routes = ['/login', '/api/v2/users/{num}/login', '/login', '/conta/entrar'];
    const on = statesOf({ alb: 'collecting' });
    const keys = coverageSuggestions(facts(on, false, routes, (route) => route === '/conta/entrar'))
      .filter((item) => item.kind === 'route_without_rule')
      .map((item) => item.route);
    expect(keys).toEqual(['/login', '/api/v2/users/{num}/login']);
    const off = statesOf({});
    expect(
      coverageSuggestions(facts(off, false, routes)).filter((item) => item.kind === 'route_without_rule'),
    ).toEqual([]);
  });
});

describe('a rota da sugestão como caminho de regra', () => {
  it('troca o trecho mascarado por * e o {etc} por **, e o resultado é um caminho de regra válido', () => {
    expect(routeGlobOfSuggestion('/login')).toBe('/login');
    expect(routeGlobOfSuggestion('/api/v2/users/{num}/login')).toBe('/api/v2/users/*/login');
    expect(routeGlobOfSuggestion('/Conta/{token}/Entrar')).toBe('/conta/*/entrar');
    expect(routeGlobOfSuggestion('/api/abc{num}/x')).toBe('/api/*/x');
    expect(routeGlobOfSuggestion('/a/b/{etc}')).toBe('/a/b/**');
    expect(routeGlobOfSuggestion('/')).toBe('/');
    for (const route of ['/api/v2/users/{num}/login', '/a/{uuid}/{hex}/{etc}', '/x/{email}']) {
      expect(isDetectionRouteGlob(routeGlobOfSuggestion(route)), route).toBe(true);
    }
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

  it('aceita o caso de uso novo (título de uma linha e descrição) e recusa a mistura com a sugestão', () => {
    const newCase = {
      title: 'Login de país novo',
      description: 'Avisar quando o login vem de\num país novo.',
    };
    expect(coverageRequestSchema.safeParse({ newCase }).success).toBe(true);
    expect(coverageRequestSchema.safeParse({ newCase, key: 'ioc-rule' }).success).toBe(false);
    expect(coverageRequestSchema.safeParse({ newCase: { ...newCase, title: 'a\nb' } }).success).toBe(false);
    expect(coverageRequestSchema.safeParse({ newCase: { ...newCase, description: ' ' } }).success).toBe(
      false,
    );
    expect(
      coverageRequestSchema.safeParse({ newCase: { ...newCase, description: 'x'.repeat(1501) } }).success,
    ).toBe(false);
    expect(
      coverageRequestSchema.safeParse({ newCase: { ...newCase, title: `a${String.fromCharCode(7)}` } })
        .success,
    ).toBe(false);
  });
});
