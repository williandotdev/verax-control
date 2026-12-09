import { DEFAULT_LOGIN_TUNING, type DetectionAiProposal, detectionAiProposalSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { checkProposal, type ProposalState, tunedValues } from './proposals.js';

const IOC_LIST = '018f2c1e-0000-7000-8000-0000000b0001';
const ALLOW_LIST = '018f2c1e-0000-7000-8000-0000000b0002';
const OTHER_TENANT_LIST = '018f2c1e-0000-7000-8000-0000000b0099';

const state: ProposalState = {
  tunings: new Map([['SC-0002', { base: DEFAULT_LOGIN_TUNING, enabled: true }]]),
  lists: new Map([
    [IOC_LIST, { kind: 'ip_cidr', purpose: 'ioc' }],
    [ALLOW_LIST, { kind: 'ip_cidr', purpose: 'allow' }],
  ]),
};

/** A proposta como chega do plano de controle: já conferida pela forma. */
const proposal = (value: unknown): DetectionAiProposal => detectionAiProposalSchema.parse(value);

const tuning = (changes: { group: string; param: string; value: number }[], enabled: boolean | null = null) =>
  proposal({ kind: 'tuning', scenarioId: 'SC-0002', changes, enabled, rationale: 'Menos ruído.' });

const routeRule = (allowListIds: string[], sourceId: string | null = null) =>
  proposal({
    kind: 'rule',
    rule: {
      kind: 'route_rate',
      name: 'Limite no login',
      level: 10,
      mitre: 'T1110',
      mode: 'observe',
      spec: {
        specVersion: 1,
        sourceId,
        host: null,
        path: '/entrar',
        methods: ['POST'],
        statusClasses: ['4xx'],
        userAgents: [],
        key: 'client',
        threshold: 30,
        windowMinutes: 5,
        allowListIds,
      },
    },
    rationale: 'A rota de login não tem limite.',
  });

describe('conferência das propostas da IA no nó', () => {
  it('parâmetros: aceita a mudança dentro dos limites e devolve os valores como o formulário os grava', () => {
    const accepted = tuning([{ group: 'bruteForce', param: 'failures', value: 40 }]);
    expect(checkProposal(accepted, state)).toEqual(accepted);
    const values = tunedValues(accepted as Extract<DetectionAiProposal, { kind: 'tuning' }>, {
      base: DEFAULT_LOGIN_TUNING,
      enabled: true,
    });
    expect(values?.values.bruteForce.failures).toBe(40);
    expect(values?.values.distributed).toEqual(DEFAULT_LOGIN_TUNING.distributed);
    expect(values?.enabled).toBe(true);
  });

  it('parâmetros: descarta o que não existe, sai dos limites, foge do passo ou não muda nada', () => {
    expect(checkProposal(tuning([{ group: 'bruteForce', param: 'nada', value: 40 }]), state)).toBeNull();
    expect(checkProposal(tuning([{ group: 'outro', param: 'failures', value: 40 }]), state)).toBeNull();
    expect(checkProposal(tuning([{ group: 'bruteForce', param: 'failures', value: 2 }]), state)).toBeNull();
    // A janela anda de 5 em 5 minutos.
    expect(
      checkProposal(tuning([{ group: 'bruteForce', param: 'windowMinutes', value: 7 }]), state),
    ).toBeNull();
    expect(
      checkProposal(
        tuning([{ group: 'bruteForce', param: 'failures', value: DEFAULT_LOGIN_TUNING.bruteForce.failures }]),
        state,
      ),
    ).toBeNull();
    // Desligar sem mudar valor é uma mudança.
    expect(
      checkProposal(
        tuning(
          [{ group: 'bruteForce', param: 'failures', value: DEFAULT_LOGIN_TUNING.bruteForce.failures }],
          false,
        ),
        state,
      ),
    ).not.toBeNull();
    expect(
      checkProposal(
        proposal({
          kind: 'tuning',
          scenarioId: 'SC-0001',
          changes: [{ group: 'bruteForce', param: 'failures', value: 40 }],
          enabled: null,
          rationale: 'x',
        }),
        state,
      ),
    ).toBeNull();
  });

  it('regra: as listas citadas são deste cliente e da finalidade certa; o balanceador não vem da IA', () => {
    expect(checkProposal(routeRule([ALLOW_LIST]), state)).not.toBeNull();
    expect(checkProposal(routeRule([IOC_LIST]), state)).toBeNull();
    expect(checkProposal(routeRule([OTHER_TENANT_LIST]), state)).toBeNull();
    expect(checkProposal(routeRule([], '018f2c1e-0000-7000-8000-0000000c0001'), state)).toBeNull();
    const ioc = proposal({
      kind: 'rule',
      rule: {
        kind: 'ioc_match',
        name: 'Endereços do incidente',
        level: 12,
        mitre: null,
        mode: 'observe',
        spec: { specVersion: 1, listIds: [IOC_LIST], albTraffic: true, findings: true },
      },
      rationale: 'Vigiar os endereços.',
    });
    expect(checkProposal(ioc, state)).toEqual(ioc);
    expect(
      checkProposal(
        proposal({
          ...ioc,
          rule: {
            ...(ioc as { rule: object }).rule,
            spec: { specVersion: 1, listIds: [ALLOW_LIST], albTraffic: true, findings: false },
          },
        }),
        state,
      ),
    ).toBeNull();
  });

  it('lista: a nova passa; a existente tem de ser deste cliente, do mesmo tipo e finalidade', () => {
    const list = { name: 'Endereços do incidente', kind: 'ip_cidr', purpose: 'ioc', description: null };
    expect(
      checkProposal(proposal({ kind: 'list', targetListId: null, list, entries: [], rationale: 'x' }), state),
    ).not.toBeNull();
    const add = (targetListId: string, kind = 'ip_cidr', purpose = 'ioc') =>
      proposal({
        kind: 'list',
        targetListId,
        list: { ...list, kind, purpose },
        entries: kind === 'ip_cidr' ? ['203.0.113.7'] : ['exemplo.com.br'],
        rationale: 'x',
      });
    expect(checkProposal(add(IOC_LIST), state)).not.toBeNull();
    expect(checkProposal(add(ALLOW_LIST), state)).toBeNull();
    expect(checkProposal(add(OTHER_TENANT_LIST), state)).toBeNull();
    expect(checkProposal(add(IOC_LIST, 'domain'), state)).toBeNull();
  });

  it('caso novo: passa como pedido à Verax', () => {
    const newCase = proposal({
      kind: 'new_case',
      title: 'Login de país novo',
      description: 'Avisar quando o login vem de um país em que o usuário nunca entrou.',
      rationale: 'Pede lógica nova no motor.',
    });
    expect(checkProposal(newCase, state)).toEqual(newCase);
  });
});
