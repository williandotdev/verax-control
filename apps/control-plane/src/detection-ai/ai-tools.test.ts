import { describe, expect, it } from 'vitest';
import { costOf, priceOf } from './ai-pricing.js';
import { AI_TOOLS, proposalFromTool } from './ai-tools.js';

const LIST = '6f1c2b8e-2d4a-4b6e-9a51-3c7d8e9f0a1b';

/** Todo objeto do esquema estrito tem `additionalProperties: false` e todas as chaves em `required`. */
function strictEverywhere(schema: unknown): boolean {
  if (Array.isArray(schema)) return schema.every(strictEverywhere);
  if (typeof schema !== 'object' || schema === null) return true;
  const node = schema as Record<string, unknown>;
  if (node['type'] === 'object') {
    const keys = Object.keys((node['properties'] as Record<string, unknown> | undefined) ?? {});
    if (node['additionalProperties'] !== false) return false;
    if (JSON.stringify([...(node['required'] as string[])].sort()) !== JSON.stringify(keys.sort()))
      return false;
  }
  for (const forbidden of ['minimum', 'maximum', 'minLength', 'maxLength']) {
    if (forbidden in node) return false;
  }
  return Object.values(node).every(strictEverywhere);
}

describe('ferramentas da IA (só propõem)', () => {
  it('os esquemas cabem no modo estrito', () => {
    expect(AI_TOOLS.map((tool) => tool.name)).toEqual([
      'propose_tuning',
      'propose_rule',
      'propose_list',
      'request_new_case',
    ]);
    for (const tool of AI_TOOLS) {
      expect(tool.strict).toBe(true);
      expect(tool.eager_input_streaming).toBe(true);
      expect(strictEverywhere(tool.input_schema)).toBe(true);
    }
  });

  it('regra de limite numa rota: vira a criação de regra do protocolo, em observação', () => {
    const proposal = proposalFromTool('propose_rule', {
      name: 'Muitos POST no login',
      level: 8,
      mitre: 'T1110',
      ruleKind: 'route_rate',
      routeRate: {
        host: null,
        path: '/api/login',
        methods: ['POST'],
        statusClasses: ['4xx'],
        userAgents: ['script'],
        key: 'client',
        threshold: 30,
        windowMinutes: 5,
        allowListIds: [LIST],
      },
      iocMatch: null,
      rationale: 'Picos de POST com erro vindos de scripts.',
    });
    expect(proposal).toMatchObject({
      kind: 'rule',
      rule: {
        kind: 'route_rate',
        mode: 'observe',
        spec: { specVersion: 1, sourceId: null, path: '/api/login' },
      },
    });
  });

  it('descarta o que não passa: os dois tipos de especificação, nível fora da faixa, valor fora do tipo da lista', () => {
    const base = {
      name: 'x',
      level: 8,
      mitre: null,
      ruleKind: 'ioc_match',
      routeRate: null,
      iocMatch: { listIds: [LIST], albTraffic: true, findings: false },
      rationale: 'r',
    };
    expect(proposalFromTool('propose_rule', base)).not.toBeNull();
    expect(proposalFromTool('propose_rule', { ...base, level: 20 })).toBeNull();
    expect(
      proposalFromTool('propose_rule', {
        ...base,
        routeRate: {
          host: null,
          path: '/',
          methods: [],
          statusClasses: [],
          userAgents: [],
          key: 'client',
          threshold: 1,
          windowMinutes: 1,
          allowListIds: [],
        },
      }),
    ).toBeNull();
    const list = {
      targetListId: null,
      list: { name: 'Monitores', kind: 'ip_cidr', purpose: 'allow', description: null },
      entries: ['198.51.100.7', '198.51.100.0/24'],
      rationale: 'O monitor externo gera os alertas.',
    };
    expect(proposalFromTool('propose_list', list)).toMatchObject({ kind: 'list', entries: list.entries });
    expect(proposalFromTool('propose_list', { ...list, entries: ['nao-e-ip'] })).toBeNull();
    expect(proposalFromTool('propose_list', { ...list, targetListId: LIST, entries: [] })).toBeNull();
    expect(
      proposalFromTool('request_new_case', { title: 'Novo', description: 'Detectar X', rationale: 'r' }),
    ).toEqual({
      kind: 'new_case',
      title: 'Novo',
      description: 'Detectar X',
      rationale: 'r',
    });
    expect(proposalFromTool('apagar_tudo', {})).toBeNull();
    expect(proposalFromTool('propose_tuning', { kind: 'list', scenarioId: 'SC-0002' })).toBeNull();
  });
});

describe('preço da IA', () => {
  it('modelo fora da tabela paga o maior preço; sufixo de data vale o prefixo', () => {
    expect(priceOf('claude-opus-5-5')).toMatchObject({ input: 4, output: 20 });
    expect(priceOf('claude-opus-5-20260101')).toMatchObject({ input: 5, output: 25 });
    expect(priceOf('modelo-desconhecido')).toMatchObject({ input: 5, output: 25, cacheWrite: 6.25 });
    expect(
      costOf([
        {
          model: 'claude-opus-5-5',
          input_tokens: 1_000_000,
          output_tokens: 1_000_000,
          cache_read_input_tokens: 1_000_000,
          cache_creation_input_tokens: 1_000_000,
        },
      ]).costNanoUsd,
    ).toBe((4 + 20 + 0.2 + 5) * 1_000_000_000);
  });
});
