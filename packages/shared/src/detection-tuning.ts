import { z } from 'zod';

/**
 * Os parâmetros de um caso de uso do padrão da Verax por cliente (os "multiplicadores", pedido do responsável de
 * 08/12/2026: "depois de falhar quantas vezes? falhas no mesmo IP?"). O contrato de `/v1/detection-tunings`.
 *
 * - Só entra parâmetro que o motor do produto aplica de verdade. A correlação do Wazuh fica no XML de fábrica (o
 *   `CLAUDE.md` proíbe correlação nova lá), então as regras do Wazuh de um caso de uso não ganham parâmetro.
 * - Hoje, o caso de uso "Força bruta e adivinhação de senha" (`SC-0002`), nas três regras de login do motor dos logs do
 *   balanceador (`apps/api/src/weblogs/rules.ts`): a força bruta por endereço (990405), as falhas seguidas de sucesso
 *   (990406) e a força bruta distribuída (990407). O padrão de cada parâmetro é o valor de sempre do motor (conferido por
 *   teste na API), com limites.
 * - O agrupamento não é parâmetro: o log do balanceador não traz a conta, então as falhas contam por endereço e por rota
 *   (as de endereços diferentes não se somam, fora a distribuída, que exige muitos endereços com poucas falhas cada um).
 *   A frase do efeito diz isso.
 * - Um ajuste por cliente e caso de uso. Desligado, vale o padrão (a detecção do padrão nunca é desligada por aqui).
 *
 * Quem implementa e muda: o administrador do cliente e a equipe da Verax (`canWriteDetectionRules`), conferido na API.
 */

/** O caso de uso com parâmetros: "Força bruta e adivinhação de senha". */
export const LOGIN_TUNING_SCENARIO = 'SC-0002';
export const DETECTION_TUNING_SCENARIOS = [LOGIN_TUNING_SCENARIO] as const;
export type DetectionTuningScenario = (typeof DETECTION_TUNING_SCENARIOS)[number];

export interface TuningParam {
  label: string;
  default: number;
  min: number;
  max: number;
  /** Os valores aceitos são múltiplos disto (a janela anda de 5 em 5 min, o tamanho de um arquivo de log do ALB). */
  step: number;
}

/** Os grupos (uma regra do motor cada um), na ordem da tela. */
export const LOGIN_TUNING_GROUPS = ['failuresThenSuccess', 'bruteForce', 'distributed'] as const;
export type LoginTuningGroup = (typeof LOGIN_TUNING_GROUPS)[number];

/** A janela em minutos: de 5 a 60, de 5 em 5 (o motor guarda os últimos 60 min em pedaços de 5). */
const WINDOW_MIN = 5;
const WINDOW_MAX = 60;

/** As regras do caso de uso de login, com os parâmetros e o que é fixo nelas. */
export const LOGIN_TUNING_RULES = {
  failuresThenSuccess: {
    ruleId: '990406',
    title: 'Falhas de login seguidas de sucesso',
    params: {
      failures: { label: 'Falhas antes do sucesso', default: 10, min: 3, max: 200, step: 1 },
      windowMinutes: {
        label: 'Janela das falhas (minutos)',
        default: 60,
        min: WINDOW_MIN,
        max: WINDOW_MAX,
        step: 5,
      },
    },
  },
  bruteForce: {
    ruleId: '990405',
    title: 'Força bruta por um mesmo endereço',
    params: {
      failures: { label: 'Falhas', default: 20, min: 3, max: 1000, step: 1 },
      windowMinutes: {
        label: 'Janela (minutos)',
        default: 15,
        min: WINDOW_MIN,
        max: WINDOW_MAX,
        step: 5,
      },
    },
  },
  distributed: {
    ruleId: '990407',
    title: 'Força bruta distribuída',
    params: {
      failures: { label: 'Falhas somadas', default: 500, min: 50, max: 100_000, step: 1 },
      clients: { label: 'Endereços diferentes', default: 30, min: 5, max: 1000, step: 1 },
    },
  },
} as const satisfies Record<
  LoginTuningGroup,
  { ruleId: string; title: string; params: Record<string, TuningParam> }
>;

/** A janela da distribuída é a curta do motor, fixa. */
export const DISTRIBUTED_WINDOW_MINUTES = 15;
/** O nível alto (ou crítico) sai com cinco vezes o limite, como no padrão (20 e 100; 10 e 50). */
export const LOGIN_TUNING_HIGH_FACTOR = 5;
/** Endereço com cara de rede compartilhada (muitos navegadores e logins certos): os limites por endereço valem 5 vezes. */
export const LOGIN_TUNING_SHARED_FACTOR = 5;

const paramSchema = (param: TuningParam) =>
  z
    .int()
    .min(param.min)
    .max(param.max)
    .multipleOf(param.step, { error: `Use um múltiplo de ${param.step}.` });

const rules = LOGIN_TUNING_RULES;

/** Os valores do caso de uso de login (versão 1 do JSON gravado). */
export const loginTuningSchema = z.strictObject({
  failuresThenSuccess: z.strictObject({
    failures: paramSchema(rules.failuresThenSuccess.params.failures),
    windowMinutes: paramSchema(rules.failuresThenSuccess.params.windowMinutes),
  }),
  bruteForce: z.strictObject({
    failures: paramSchema(rules.bruteForce.params.failures),
    windowMinutes: paramSchema(rules.bruteForce.params.windowMinutes),
  }),
  distributed: z.strictObject({
    failures: paramSchema(rules.distributed.params.failures),
    clients: paramSchema(rules.distributed.params.clients),
  }),
});
export type LoginTuning = z.infer<typeof loginTuningSchema>;

/** O padrão da Verax: os valores de sempre do motor. */
export const DEFAULT_LOGIN_TUNING: LoginTuning = {
  failuresThenSuccess: {
    failures: rules.failuresThenSuccess.params.failures.default,
    windowMinutes: rules.failuresThenSuccess.params.windowMinutes.default,
  },
  bruteForce: {
    failures: rules.bruteForce.params.failures.default,
    windowMinutes: rules.bruteForce.params.windowMinutes.default,
  },
  distributed: {
    failures: rules.distributed.params.failures.default,
    clients: rules.distributed.params.clients.default,
  },
};

/** Os valores são os do padrão. */
export const isDefaultLoginTuning = (values: LoginTuning): boolean =>
  LOGIN_TUNING_GROUPS.every((group) =>
    Object.entries(values[group]).every(
      ([key, value]) => (DEFAULT_LOGIN_TUNING[group] as Record<string, number>)[key] === value,
    ),
  );

const times = (count: number): string => (count === 1 ? '1 vez' : `${count} vezes`);
const minutes = (count: number): string => `${count} min`;

/**
 * A frase do efeito de cada regra com os valores dados, para mostrar junto do parâmetro. O cap da distribuída (até quantas
 * falhas cada endereço tem para contar nela) é o limite da força bruta por endereço: quem passa dele cai na 990405.
 */
export function loginTuningEffects(values: LoginTuning): Record<LoginTuningGroup, string> {
  const { failuresThenSuccess: success, bruteForce: brute, distributed } = values;
  return {
    failuresThenSuccess:
      `Dispara quando o mesmo endereço erra o login ${times(success.failures)} na mesma rota em até ` +
      `${minutes(success.windowMinutes)} e depois entra. Falhas de endereços diferentes não se somam. Com ` +
      `${success.failures * LOGIN_TUNING_HIGH_FACTOR} falhas ou mais, crítica.`,
    bruteForce:
      `Dispara quando o mesmo endereço erra o login ${times(brute.failures)} na mesma rota em ` +
      `${minutes(brute.windowMinutes)}, com as falhas sendo 70% ou mais das tentativas. Com ` +
      `${brute.failures * LOGIN_TUNING_HIGH_FACTOR} ou mais, alta.`,
    distributed:
      `Dispara quando ${distributed.clients} endereços ou mais, cada um com até ${brute.failures} falhas, somam ` +
      `${distributed.failures} falhas de login na mesma rota em ${minutes(DISTRIBUTED_WINDOW_MINUTES)}.`,
  };
}

/** O que vale para as três regras e não é parâmetro. */
export const LOGIN_TUNING_NOTES = [
  'O log do balanceador não traz a conta: as falhas contam por endereço e por rota de login.',
  `Endereço com cara de rede compartilhada (muitos navegadores e logins certos) precisa de ${LOGIN_TUNING_SHARED_FACTOR} vezes mais falhas.`,
  'O multiplicador do balanceador e o da rota declarada, quando houver, multiplicam estes números.',
  'Com o log do WAF lido pela Verax, as falhas seguidas de sucesso só alertam quando os logins do endereço vêm sem o cabeçalho do visitante (se definido) ou com impressão TLS (JA4) de ferramenta. Sem como conferir no WAF, alertam como antes.',
] as const;

// --- O sinal do WAF nas falhas seguidas de sucesso (990406, 09/12/2026) ---

/**
 * O cabeçalho que a aplicação do cliente põe em todo login para identificar o visitante (o nome é de cada cliente). Com o
 * log do WAF lido pela Verax, a 990406 só vira alerta se os logins do endereço vieram sem ele, ou com impressão TLS (JA4) de
 * ferramenta. Vazio, o sinal do cabeçalho fica desligado, e só a impressão conta. É um parâmetro do caso de uso: com o
 * ajuste desligado, vale o padrão (sem cabeçalho).
 *
 * O nome entra no texto da consulta do log do WAF (a exceção documentada em `apps/api/src/waf-insights/queries.ts`), e por
 * isso só passa na forma do cabeçalho HTTP em minúsculas: letras, algarismos e hífen, até 64. Nenhum desses caracteres é
 * especial na consulta. A API, o banco (CHECK) e a montagem da consulta conferem a mesma forma.
 */
export const VISITOR_HEADER_PATTERN = /^[a-z0-9-]{1,64}$/;
export const visitorHeaderSchema = z.string().regex(VISITOR_HEADER_PATTERN, {
  error: 'Use o nome do cabeçalho em minúsculas: letras, algarismos e hífen, até 64.',
});

// --- O contrato ---

const instant = z.iso.datetime();
const userId = z.string().max(64).nullable();

/** O ajuste implementado num cliente; `PUT /v1/detection-tunings/:scenarioId` devolve o novo. */
export const detectionTuningStoredSchema = z.strictObject({
  values: loginTuningSchema,
  enabled: z.boolean(),
  createdAt: instant,
  createdBy: userId,
  updatedAt: instant,
  updatedBy: userId,
});
export type DetectionTuningStored = z.infer<typeof detectionTuningStoredSchema>;

/** Um caso de uso com parâmetros, no cliente da sessão. */
export const detectionTuningSchema = z.strictObject({
  scenarioId: z.literal(LOGIN_TUNING_SCENARIO),
  /** O que vale agora no motor: o ajuste do cliente, ligado, ou o padrão. */
  effective: loginTuningSchema,
  defaults: loginTuningSchema,
  /** O ajuste implementado neste cliente, ligado ou não; null: nunca implementado (vale o padrão). */
  tuning: detectionTuningStoredSchema.nullable(),
  /** A fonte do motor (os logs do balanceador) está ligada neste cliente: sem ela, o ajuste não tem o que ler. */
  sourceOn: z.boolean(),
});
export type DetectionTuning = z.infer<typeof detectionTuningSchema>;

/** `GET /v1/detection-tunings`. */
export const detectionTuningListSchema = z.strictObject({
  items: z.array(detectionTuningSchema),
  /** Quem chama implementa e muda os casos de uso e as regras exclusivas (`canWriteDetectionRules`). */
  canWrite: z.boolean(),
});
export type DetectionTuningList = z.infer<typeof detectionTuningListSchema>;

/**
 * `PUT /v1/detection-tunings/:scenarioId`: implementa (a primeira vez) ou muda o ajuste; `enabled: false` desliga.
 * `visitorHeader` (desde 09/12/2026): ausente, fica o gravado (o painel de antes não o manda); null, apaga. O painel novo só
 * o manda ao servidor que responde `GET .../waf-signal` (o de antes recusaria o campo a mais).
 */
export const detectionTuningWriteSchema = z.strictObject({
  values: loginTuningSchema,
  enabled: z.boolean(),
  visitorHeader: visitorHeaderSchema.nullable().optional(),
});
export type DetectionTuningWrite = z.infer<typeof detectionTuningWriteSchema>;

export const detectionTuningScenarioSchema = z.enum(DETECTION_TUNING_SCENARIOS);

/**
 * `GET /v1/detection-tunings/:scenarioId/waf-signal` (desde 09/12/2026): o sinal do WAF da 990406 no cliente da sessão. À
 * parte da lista: o contrato dela é estrito, e um campo novo derrubaria o painel de antes. O servidor de antes responde 404,
 * e o painel novo não mostra o campo do cabeçalho.
 */
export const detectionTuningWafSignalSchema = z.strictObject({
  scenarioId: z.literal(LOGIN_TUNING_SCENARIO),
  /** O cabeçalho gravado no ajuste do caso de uso, ligado ou não; null: nenhum. */
  visitorHeader: visitorHeaderSchema.nullable(),
  /** O que o motor usa agora: o gravado, com o ajuste ligado; null: só a impressão TLS (JA4) conta. */
  effectiveVisitorHeader: visitorHeaderSchema.nullable(),
  /** O log do WAF do cliente é lido pela Verax (consultas agregadas, coletando): sem ele, a 990406 alerta como antes. */
  wafOn: z.boolean(),
});
export type DetectionTuningWafSignal = z.infer<typeof detectionTuningWafSignalSchema>;
