import { z } from 'zod';
import { FINDING_SOURCES, type FindingSource } from './findings.js';
import {
  MITRE_TACTIC_NAMES,
  MITRE_TACTICS,
  MITRE_TECHNIQUE_PATTERN,
  type MitreTacticName,
  mitreTacticsOf,
  mitreTacticsOfTechnique,
} from './mitre.js';

/**
 * Cobertura de detecção (UC-1): o catálogo de cenários de detecção. Um cenário descreve um objetivo de detecção (ex.:
 * "força bruta contra login") e junta as regras, de qualquer fonte, que servem a esse objetivo. O catálogo fica no
 * repositório, em `detections/catalog/<id>.json` (um arquivo por cenário), e descreve só regras que existem no código.
 *
 * "Cenário" não é o "caso" dos alertas (`apps/api/src/cases/`) nem o relatório `coverage` (a cobertura das contas por
 * fonte, a aba "Cobertura das fontes"). Na interface, a tela se chama "Cobertura de detecção".
 *
 * O estado declarado no arquivo não basta: o estado efetivo sai de `effectiveScenarioState`, que confere a evidência
 * contra a impressão digital (fingerprint) atual de cada regra.
 */

/** Nome da tela na interface. A aba "Cobertura das fontes" (relatório `coverage`) mantém o nome dela. */
export const DETECTION_COVERAGE_LABEL = 'Cobertura de detecção';

/**
 * Os cinco estados nascem completos (o painel novo precisa entender todos desde o começo). `sugerido` e
 * `em_desenvolvimento` são da equipe da Verax e não vivem no repositório; o arquivo do catálogo aceita só os outros três.
 */
export const DETECTION_SCENARIO_STATES = [
  'sugerido',
  'em_desenvolvimento',
  'em_teste',
  'homologado',
  'aposentado',
] as const;
export type DetectionScenarioState = (typeof DETECTION_SCENARIO_STATES)[number];

/** Os estados que um arquivo de `detections/catalog/` pode declarar. */
export const CATALOG_SCENARIO_STATES = [
  'em_teste',
  'homologado',
  'aposentado',
] as const satisfies readonly DetectionScenarioState[];
export type CatalogScenarioState = (typeof CATALOG_SCENARIO_STATES)[number];

/** O que o cliente vê, só leitura e com o rótulo do estado (decisão do responsável de 25/11/2026). */
export const CUSTOMER_VISIBLE_SCENARIO_STATES = [
  'homologado',
  'em_teste',
] as const satisfies readonly DetectionScenarioState[];

export const DETECTION_SCENARIO_STATE_LABELS: Readonly<Record<DetectionScenarioState, string>> = {
  sugerido: 'Sugerido',
  em_desenvolvimento: 'Em desenvolvimento',
  em_teste: 'Em teste',
  homologado: 'Homologado',
  aposentado: 'Aposentado',
};

/** Severidade do cenário: a da regra mais grave, ou `from_source` quando quem dá a severidade é o provedor. */
export const DETECTION_SCENARIO_SEVERITIES = ['critical', 'high', 'medium', 'low', 'from_source'] as const;
export type DetectionScenarioSeverity = (typeof DETECTION_SCENARIO_SEVERITIES)[number];

/** ID do cenário: `SC-0001`, sequencial e sem significado. É também o nome do arquivo. */
export const DETECTION_SCENARIO_ID_PATTERN = /^SC-\d{4}$/;
/** ID de regra: o mesmo que vai para o `ruleId` do achado (Wazuh ou worker). */
export const DETECTION_RULE_ID_PATTERN = /^\d{1,7}$/;
/** Impressão digital de uma regra: SHA-256 em hexadecimal, com o prefixo do algoritmo. */
export const RULE_FINGERPRINT_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** Texto de uma linha para o analista: sem caractere de controle e sem espaço nas pontas. */
const line = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[^\p{Cc}]+$/u, { error: 'caractere de controle' })
    .refine((value) => value.trim() === value, { error: 'espaço nas pontas' });

/** Apelido da equipe ou da pessoa da Verax (nunca e-mail): letras, números, espaço, ponto, hífen e sublinhado. */
const nickname = z
  .string()
  .min(2)
  .max(60)
  .regex(/^[\p{L}\p{N}][\p{L}\p{N} ._-]*$/u, { error: 'apelido inválido (sem e-mail)' });

const isoDate = z.iso.date();
const commitSha = z.string().regex(/^[0-9a-f]{40}$/, { error: 'commit inválido' });
const ruleId = z.string().regex(DETECTION_RULE_ID_PATTERN, { error: 'regra inválida' });
const fingerprint = z.string().regex(RULE_FINGERPRINT_PATTERN, { error: 'fingerprint inválida' });

/**
 * Evidência do CI: um evento de teste fictício que o CI passa pela regra a cada PR (UC-2). `fires: true` é a positiva;
 * `fires: false`, a negativa (o evento parecido que não deve disparar). Homologar exige as duas, com resultado `pass`.
 */
export const ciEvidenceSchema = z.strictObject({
  kind: z.literal('ci'),
  ruleId,
  fingerprint,
  /** Caminho do evento no repositório: `detections/evidence/<id do cenário>/<nome>.json`. */
  event: z.string().regex(/^detections\/evidence\/SC-\d{4}\/[a-z0-9][a-z0-9-]{0,80}\.json$/, {
    error: 'caminho do evento inválido',
  }),
  expected: z.strictObject({
    fires: z.boolean(),
    level: z.number().int().min(0).max(16).optional(),
  }),
  result: z.enum(['pass', 'fail']),
  date: isoDate,
  approver: nickname,
  commit: commitSha,
});

/**
 * Evidência de laboratório (opcional): o evento real numa conta de teste fica fora do repositório; o arquivo cita só o
 * hash do evento sanitizado. Não conta para homologar.
 */
export const labEvidenceSchema = z.strictObject({
  kind: z.literal('lab'),
  ruleId,
  fingerprint,
  eventSha256: z.string().regex(/^[0-9a-f]{64}$/, { error: 'hash inválido' }),
  result: z.enum(['pass', 'fail']),
  date: isoDate,
  approver: nickname,
});

export type CiEvidence = z.infer<typeof ciEvidenceSchema>;

export const scenarioEvidenceSchema = z.discriminatedUnion('kind', [ciEvidenceSchema, labEvidenceSchema]);
export type ScenarioEvidence = z.infer<typeof scenarioEvidenceSchema>;

const uniqueList = <T extends z.ZodType>(item: T, label: string) =>
  z.array(item).refine((list) => new Set(list).size === list.length, { error: `${label} repetido` });

/** Um arquivo de `detections/catalog/`. */
export const detectionScenarioSchema = z
  .strictObject({
    id: z.string().regex(DETECTION_SCENARIO_ID_PATTERN, { error: 'ID inválido' }),
    title: line(120),
    /** O objetivo da detecção, para o analista: o que ela procura e por que importa. */
    goal: line(700),
    logSources: uniqueList(z.enum(FINDING_SOURCES), 'fonte').min(1),
    rules: uniqueList(ruleId, 'regra'),
    /**
     * A lógica da detecção é do provedor (GuardDuty, Security Hub, Inspector, Access Analyzer): a Verax só responde
     * pelo repasse do achado até o painel, não pelo que o provedor detecta ou deixa de detectar.
     */
    providerDetection: z.boolean(),
    /** Só o MITRE que o código já mapeia para as regras do cenário (conferido por teste), nunca inventado. */
    mitre: z.strictObject({
      tactics: uniqueList(z.enum(MITRE_TACTIC_NAMES), 'tática'),
      techniques: uniqueList(
        z.string().regex(MITRE_TECHNIQUE_PATTERN, { error: 'técnica inválida' }),
        'técnica',
      ),
    }),
    severity: z.enum(DETECTION_SCENARIO_SEVERITIES),
    /** O que o analista faz quando o cenário dispara. */
    expectedResponse: line(900),
    /** Papel ou apelido da equipe dona do cenário (nunca e-mail). */
    owner: nickname,
    state: z.enum(CATALOG_SCENARIO_STATES),
    /** Evento raro por natureza (conta root, zona apagada): silêncio é o esperado. */
    quietExpected: z.boolean(),
    evidence: z.array(scenarioEvidenceSchema),
  })
  .refine((scenario) => scenario.state === 'aposentado' || scenario.rules.length > 0, {
    error: 'cenário sem regra só aposentado',
    path: ['rules'],
  })
  .refine((scenario) => scenario.evidence.every((item) => scenario.rules.includes(item.ruleId)), {
    error: 'evidência de regra fora do cenário',
    path: ['evidence'],
  })
  .refine(
    (scenario) =>
      scenario.evidence.every(
        (item) => item.kind !== 'ci' || item.event.startsWith(`detections/evidence/${scenario.id}/`),
      ),
    { error: 'evento de outro cenário', path: ['evidence'] },
  )
  .refine((scenario) => scenario.providerDetection === (scenario.severity === 'from_source'), {
    error: 'severidade "from_source" só (e sempre) em detecção do provedor',
    path: ['severity'],
  });
export type DetectionScenario = z.infer<typeof detectionScenarioSchema>;

/** Por que o estado efetivo não é o declarado. */
export type EffectiveStateReason =
  | `rule_missing:${string}`
  | `rule_changed:${string}`
  | `missing_evidence:${string}`
  | `evidence_failed:${string}`;

export interface EffectiveScenarioState {
  state: DetectionScenarioState;
  /** Vazio quando o efetivo é o declarado. */
  reasons: EffectiveStateReason[];
}

/**
 * O estado efetivo de um cenário. `homologado` declarado só vale se toda regra existe nesta versão e tem evidência do
 * CI positiva e negativa, com resultado `pass`, presa à fingerprint atual da regra, e nenhuma evidência do CI com essa
 * fingerprint falhou. Qualquer falta derruba o cenário para `em_teste`, com o motivo por regra. A evidência de
 * laboratório não entra na conta (é opcional). Os demais estados valem como declarados.
 *
 * @param fingerprints a fingerprint atual de cada regra da versão (`ruleId` → `sha256:...`).
 */
export function effectiveScenarioState(
  scenario: Pick<DetectionScenario, 'state' | 'rules' | 'evidence'>,
  fingerprints: ReadonlyMap<string, string>,
): EffectiveScenarioState {
  if (scenario.state !== 'homologado') return { state: scenario.state, reasons: [] };
  const reasons: EffectiveStateReason[] = [];
  // Sem regra não há o que homologar (o schema já recusa; a função não confia nisso).
  if (scenario.rules.length === 0) reasons.push('missing_evidence:*');
  for (const rule of scenario.rules) {
    const current = fingerprints.get(rule);
    if (current === undefined) {
      reasons.push(`rule_missing:${rule}`);
      continue;
    }
    const ci = scenario.evidence.filter(
      (item): item is CiEvidence => item.kind === 'ci' && item.ruleId === rule,
    );
    const valid = ci.filter((item) => item.fingerprint === current);
    if (valid.some((item) => item.result === 'fail')) {
      reasons.push(`evidence_failed:${rule}`);
      continue;
    }
    const passed = valid.filter((item) => item.result === 'pass');
    const positive = passed.some((item) => item.expected.fires);
    const negative = passed.some((item) => !item.expected.fires);
    if (positive && negative) continue;
    reasons.push(ci.length > valid.length ? `rule_changed:${rule}` : `missing_evidence:${rule}`);
  }
  return reasons.length === 0 ? { state: 'homologado', reasons } : { state: 'em_teste', reasons };
}

// --- A cobertura para um cliente (UC-3): `GET /v1/detection-coverage` ---

/**
 * O estado de uma fonte de log para o cliente, pelo que o nó sabe dela:
 * - `collecting`: há dado chegando;
 * - `pending`: ligada e autorizada, ainda sem dado (a fonte calma, como o GuardDuty sem achado, fica aqui);
 * - `problem`: ligada, mas a coleta parou ou falhou (permissão, leitura, fonte sumida);
 * - `missing`: o cliente não tem a fonte ligada.
 */
export const COVERAGE_SOURCE_STATES = ['collecting', 'pending', 'problem', 'missing'] as const;
export type CoverageSourceState = (typeof COVERAGE_SOURCE_STATES)[number];

export const COVERAGE_SOURCE_STATE_LABELS: Readonly<Record<CoverageSourceState, string>> = {
  collecting: 'Coletando',
  pending: 'Ligada, aguardando dados',
  problem: 'Com problema',
  missing: 'Não ligada',
};

/** A fonte ligada (com ou sem dado ainda): o cenário dela pode disparar. */
export const isCoverageSourceOn = (state: CoverageSourceState): boolean =>
  state === 'collecting' || state === 'pending';

/** O que fazer para ligar cada fonte (o texto da "precisa de fonte"). */
export const COVERAGE_SOURCE_ACTIONS: Readonly<Record<FindingSource, string>> = {
  cloudtrail: 'Autorize a trilha do CloudTrail da conta AWS em Fontes.',
  guardduty: 'Ligue o GuardDuty na conta AWS e autorize a leitura dos achados em Fontes.',
  waf: 'Ligue o log da Web ACL do WAF num bucket e autorize a fonte em Fontes.',
  security_hub: 'Ligue o Security Hub na conta AWS e autorize a leitura dos achados em Fontes.',
  inspector: 'Ligue o Inspector na conta AWS e autorize a leitura dos achados em Fontes.',
  access_analyzer: 'Crie um analisador no IAM Access Analyzer e autorize a leitura dos achados em Fontes.',
  vpc_flow: 'Ligue os flow logs da VPC num bucket e autorize a fonte em Fontes.',
  alb: 'Ligue o log de acesso do balanceador (ALB) e autorize a fonte em Fontes.',
  cloudwatch_logs: 'Autorize os grupos do CloudWatch Logs da conta AWS em Fontes.',
  gcp_audit: 'Conecte o projeto da GCP em Fontes.',
  cloudflare_audit: 'Conecte a conta do Cloudflare em Fontes.',
  cloudflare_waf: 'Conecte a conta do Cloudflare em Fontes.',
  wazuh_agent: 'Instale o agente nas instâncias (Fontes, aba Agentes).',
};

/**
 * A situação de um cenário para este cliente, só pelas fontes dele (o pedido: "ativo" é a fonte do cenário coletando):
 * - `active`: uma fonte dele está ligada (`collecting` ou `pending`): ele roda nos dados do cliente e alerta;
 * - `needs_source`: nenhuma fonte dele está ligada (a lista diz qual falta e o que fazer);
 * - `retired`: aposentado (só a equipe da Verax vê).
 *
 * A homologação é outra coisa e vai à parte, no `state` do cenário ("Homologado" ou "Em teste"): um caso ativo pode estar
 * em teste (roda e alerta; a Verax ainda junta a evidência do teste automático para homologar).
 */
export const COVERAGE_SITUATIONS = ['active', 'needs_source', 'retired'] as const;
export type CoverageSituation = (typeof COVERAGE_SITUATIONS)[number];

export const COVERAGE_SITUATION_LABELS: Readonly<Record<CoverageSituation, string>> = {
  active: 'Ativo',
  needs_source: 'Precisa de fonte',
  retired: 'Aposentado',
};

/** A situação pelo estado efetivo do cenário (só o aposentado conta) e pelo estado das fontes dele. */
export function coverageSituation(
  state: DetectionScenarioState,
  sources: readonly { state: CoverageSourceState }[],
): CoverageSituation {
  if (state === 'aposentado') return 'retired';
  return sources.some((source) => isCoverageSourceOn(source.state)) ? 'active' : 'needs_source';
}

/** As táticas que o cenário cobre: as declaradas e as das técnicas dele (pela matriz do ATT&CK). */
export const scenarioTactics = (mitre: DetectionScenario['mitre']): MitreTacticName[] =>
  mitreTacticsOf(mitre.techniques, mitre.tactics);

const sourceStateSchema = z.strictObject({
  source: z.enum(FINDING_SOURCES),
  state: z.enum(COVERAGE_SOURCE_STATES),
});

export const coverageScenarioSchema = z.strictObject({
  id: z.string().regex(DETECTION_SCENARIO_ID_PATTERN),
  title: z.string().min(1).max(120),
  goal: z.string().min(1).max(700),
  expectedResponse: z.string().min(1).max(900),
  severity: z.enum(DETECTION_SCENARIO_SEVERITIES),
  providerDetection: z.boolean(),
  quietExpected: z.boolean(),
  /** As táticas já completadas pelas técnicas (`scenarioTactics`). */
  mitre: z.strictObject({
    tactics: z.array(z.enum(MITRE_TACTIC_NAMES)),
    techniques: z.array(z.string().regex(MITRE_TECHNIQUE_PATTERN)),
  }),
  /** O estado efetivo (`effectiveScenarioState`), não o declarado. */
  state: z.enum(DETECTION_SCENARIO_STATES),
  situation: z.enum(COVERAGE_SITUATIONS),
  /** As fontes do cenário, com o estado de cada uma no cliente. */
  sources: z.array(sourceStateSchema).min(1),
  /**
   * O cenário é o detector das regras exclusivas do cliente (990600 a 990602): só dispara com uma regra cadastrada para
   * ele. A tela o mostra junto das regras exclusivas, não no padrão da Verax, e a cobertura por tática conta as regras.
   */
  perCustomer: z.boolean(),
});
export type CoverageScenario = z.infer<typeof coverageScenarioSchema>;

/**
 * As sugestões, geradas a cada leitura só do que o nó sabe do cliente (nada de cliente no código):
 * - `enable_source`: uma fonte que falta destrava os cenários de `scenarios` (as do Cloudflare, que vêm da mesma conexão,
 *   numa sugestão só, `cloudflare_audit`);
 * - `route_without_rule`: uma rota de login (declarada ou vista pelo motor do ALB) sem limite próprio;
 * - `ioc_list_empty`: uma lista de IOCs sem nenhum valor válido;
 * - `ioc_rule_missing`: nenhuma regra de IOC (os endereços de um incidente não são vigiados);
 * - `scenarios_testing`: cenários ativos neste cliente e ainda em teste (só a equipe da Verax vê: é o trabalho de
 *   homologar).
 */
export const COVERAGE_SUGGESTION_KINDS = [
  'enable_source',
  'route_without_rule',
  'ioc_list_empty',
  'ioc_rule_missing',
  'scenarios_testing',
] as const;
export type CoverageSuggestionKind = (typeof COVERAGE_SUGGESTION_KINDS)[number];

/** A chave de uma sugestão: o tipo e o que ela cita. É o que o "Pedir à Verax" grava. */
export const COVERAGE_SUGGESTION_KEY_PATTERN =
  /^(?:source:[a-z_]{2,32}|route:\/[\x21-\x7e]{0,255}|ioc-list:[0-9a-f-]{36}|ioc-rule|testing)$/;

export const coverageSuggestionSchema = z.strictObject({
  key: z.string().max(300).regex(COVERAGE_SUGGESTION_KEY_PATTERN),
  kind: z.enum(COVERAGE_SUGGESTION_KINDS),
  /** `enable_source`: a fonte. */
  source: z.enum(FINDING_SOURCES).nullable(),
  /** Os cenários que a sugestão destrava (`enable_source`) ou que estão em teste (`scenarios_testing`). */
  scenarios: z.array(z.string().regex(DETECTION_SCENARIO_ID_PATTERN)),
  /** `route_without_rule`: a rota (o caminho mascarado ou o declarado). */
  route: z.string().max(256).nullable(),
  /** `ioc_list_empty`: a lista. */
  list: z.strictObject({ id: z.uuid(), name: z.string().min(1).max(80) }).nullable(),
  /** O último "Pedir à Verax" desta sugestão (pela trilha do cliente, últimos 90 dias); null sem pedido. */
  requestedAt: z.iso.datetime().nullable(),
});
export type CoverageSuggestion = z.infer<typeof coverageSuggestionSchema>;

/** Por tática do ATT&CK: o que o produto sabe detectar neste cliente (não os alertas que ocorreram). */
export const coverageTacticSchema = z.strictObject({
  tactic: z.enum(MITRE_TACTIC_NAMES),
  /**
   * Técnicas cobertas nesta tática: só as dos cenários ativos e das regras exclusivas ligadas. A do cenário que precisa
   * de fonte não entra (sem fonte, nada é detectado).
   */
  techniques: z.array(z.string().regex(MITRE_TECHNIQUE_PATTERN)),
  /** Cenários do padrão ativos neste cliente (homologados ou em teste). */
  active: z.int().min(0),
  /** Cenários do padrão que cairiam nesta tática, mas precisam de fonte: não contam como cobertura. */
  needsSource: z.int().min(0),
  /** Regras exclusivas do cliente, ligadas, cuja técnica cai nesta tática. */
  customRules: z.int().min(0),
});
export type CoverageTactic = z.infer<typeof coverageTacticSchema>;

export const COVERAGE_REQUEST_DAYS = 90;

/** `GET /v1/detection-coverage`. */
export const detectionCoverageSchema = z.strictObject({
  /** O catálogo embutido na versão; `available: false` quando a versão veio sem ele (nada a mostrar). */
  catalog: z.strictObject({ available: z.boolean() }),
  scenarios: z.array(coverageScenarioSchema),
  /** Só para quem administra (as regras do cliente ensinariam a quem ataca); null para os outros papéis. */
  customRules: z
    .strictObject({
      total: z.int().min(0),
      alerting: z.int().min(0),
      observing: z.int().min(0),
      disabled: z.int().min(0),
    })
    .nullable(),
  /** Só para quem administra; null para os outros papéis. */
  suggestions: z.array(coverageSuggestionSchema).nullable(),
  /** As 14 táticas, na ordem da cadeia de ataque. */
  mitre: z.array(coverageTacticSchema).length(MITRE_TACTICS.length),
});
export type DetectionCoverage = z.infer<typeof detectionCoverageSchema>;

/** Sem caractere de controle (a quebra de linha, o retorno e a tabulação passam). */
const noControl = (value: string): boolean =>
  ![...value].some((char) => {
    const code = char.charCodeAt(0);
    return (code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127;
  });

/**
 * Um caso de uso novo pedido à Verax (09/12/2026, a proposta da IA da tela "Casos de uso" que precisa de lógica nova no
 * motor): o título e o que detectar, revisados pela pessoa antes de mandar.
 */
export const coverageNewCaseSchema = z.strictObject({
  title: z
    .string()
    .trim()
    .min(1, { error: 'Informe o título.' })
    .max(120)
    .refine((value) => noControl(value) && !value.includes('\n'), { error: 'Use uma linha só.' }),
  description: z
    .string()
    .trim()
    .min(1, { error: 'Descreva o que detectar.' })
    .max(1500)
    .refine(noControl, { error: 'Caractere não permitido.' }),
});
export type CoverageNewCase = z.infer<typeof coverageNewCaseSchema>;

/**
 * `POST /v1/detection-coverage/requests`: o "Pedir à Verax" de uma sugestão que o cliente vê agora (`key`) ou de um caso
 * de uso novo (`newCase`). O servidor de antes só conhece o primeiro (o segundo recebe 400).
 */
export const coverageRequestSchema = z.union([
  z.strictObject({
    key: z.string().max(300).regex(COVERAGE_SUGGESTION_KEY_PATTERN, { error: 'sugestão inválida' }),
  }),
  z.strictObject({ newCase: coverageNewCaseSchema }),
]);
export type CoverageRequest = z.infer<typeof coverageRequestSchema>;

export const coverageRequestResultSchema = z.strictObject({
  key: z.string(),
  requestedAt: z.iso.datetime(),
});
export type CoverageRequestResult = z.infer<typeof coverageRequestResultSchema>;

/** A resposta do pedido de um caso de uso novo. */
export const coverageNewCaseResultSchema = z.strictObject({
  newCase: coverageNewCaseSchema,
  requestedAt: z.iso.datetime(),
});
export type CoverageNewCaseResult = z.infer<typeof coverageNewCaseResultSchema>;
/** Quantos casos novos um cliente pede em 24 h (a trilha não vira depósito). */
export const COVERAGE_NEW_CASE_DAILY_LIMIT = 20;

/** A tática tem cobertura de fato: um cenário ativo ou uma regra exclusiva ligada (o que precisa de fonte não conta). */
export const isTacticCovered = (tactic: Pick<CoverageTactic, 'active' | 'customRules'>): boolean =>
  tactic.active + tactic.customRules > 0;

/**
 * A cobertura por tática (a aba MITRE de Detecções): os cenários do padrão da Verax ativos e os que precisam de fonte (o
 * aposentado e o detector das regras do cliente não contam) e as regras exclusivas ligadas, pela técnica de cada uma. As
 * técnicas cobertas são só as do que roda: o cenário sem fonte entra na conta à parte, não na cobertura.
 */
export function coverageByTactic(
  scenarios: readonly Pick<CoverageScenario, 'mitre' | 'situation' | 'perCustomer'>[],
  customRuleTechniques: readonly (string | null)[],
): CoverageTactic[] {
  return MITRE_TACTICS.map(({ name }) => {
    const techniques = new Set<string>();
    const counts = { active: 0, needsSource: 0 };
    for (const scenario of scenarios) {
      if (scenario.perCustomer || scenario.situation === 'retired' || !scenario.mitre.tactics.includes(name))
        continue;
      if (scenario.situation === 'needs_source') {
        counts.needsSource += 1;
        continue;
      }
      counts.active += 1;
      for (const technique of scenario.mitre.techniques) {
        if (mitreTacticsOfTechnique(technique).includes(name)) techniques.add(technique);
      }
    }
    let customRules = 0;
    for (const technique of customRuleTechniques) {
      if (!mitreTacticsOfTechnique(technique).includes(name)) continue;
      customRules += 1;
      if (technique !== null) techniques.add(technique);
    }
    return { tactic: name, techniques: [...techniques].sort(), ...counts, customRules };
  });
}

const CUSTOMER_STATES: ReadonlySet<DetectionScenarioState> = new Set(CUSTOMER_VISIBLE_SCENARIO_STATES);

/** Um cenário do catálogo embutido, com o estado efetivo já calculado (`effectiveScenarioState`). */
export interface CatalogScenarioWithState {
  scenario: DetectionScenario;
  effective: EffectiveScenarioState;
}

/**
 * Os cenários para o cliente, na ordem do catálogo: o cliente vê os homologados e os em teste (decisão de 25/11/2026); a
 * equipe da Verax vê todos, inclusive os aposentados. `isPerCustomer` diz qual é o detector das regras do cliente.
 */
export function coverageScenarios(
  catalog: readonly CatalogScenarioWithState[],
  states: ReadonlyMap<FindingSource, CoverageSourceState>,
  verax: boolean,
  isPerCustomer: (scenario: DetectionScenario) => boolean,
): CoverageScenario[] {
  return catalog
    .filter(({ effective }) => verax || CUSTOMER_STATES.has(effective.state))
    .map(({ scenario, effective }) => {
      const sources = scenario.logSources.map((source) => ({
        source,
        state: states.get(source) ?? 'missing',
      }));
      return {
        id: scenario.id,
        title: scenario.title,
        goal: scenario.goal,
        expectedResponse: scenario.expectedResponse,
        severity: scenario.severity,
        providerDetection: scenario.providerDetection,
        quietExpected: scenario.quietExpected,
        mitre: { tactics: scenarioTactics(scenario.mitre), techniques: [...scenario.mitre.techniques] },
        state: effective.state,
        situation: coverageSituation(effective.state, sources),
        sources,
        perCustomer: isPerCustomer(scenario),
      };
    });
}

/** Uma rota de login cabe na chave da sugestão e é texto imprimível. */
const ROUTE_KEY = /^\/[\x21-\x7e]{0,255}$/;
export const MAX_ROUTE_SUGGESTIONS = 10;

/**
 * As fontes de outro provedor que não a AWS: o cliente só vê a sugestão de ligar quando já tem a conta dele (e a coleta
 * está com problema). Ao cliente só na AWS, "Ligar GCP" e "Ligar Cloudflare" seriam ruído; a equipe da Verax vê sempre.
 */
const OTHER_PROVIDER_SOURCES: ReadonlySet<FindingSource> = new Set<FindingSource>([
  'gcp_audit',
  'cloudflare_audit',
  'cloudflare_waf',
]);

/** As fontes que vêm da mesma conexão viram uma sugestão só: as duas do Cloudflare, pela de auditoria. */
const SOURCE_SUGGESTION_OF: Readonly<Partial<Record<FindingSource, FindingSource>>> = {
  cloudflare_waf: 'cloudflare_audit',
};

/**
 * A rota de uma sugestão como caminho de regra de limite: a rota vista pelo motor do ALB vem mascarada (`{num}`, `{uuid}`,
 * `{hex}`, `{email}`, `{token}` no lugar do texto de quem acessa, `{etc}` no lugar do resto do caminho), e o caminho da
 * regra não aceita `{`. O trecho com marcador vira `*`; o `{etc}` vira `**` (um só por caminho). Em minúsculas, como a
 * regra guarda.
 */
export function routeGlobOfSuggestion(route: string): string {
  if (route === '/' || !route.startsWith('/')) return route.toLowerCase();
  let doubled = false;
  const segments = route
    .slice(1)
    .split('/')
    .map((segment) => {
      if (segment === '{etc}' && !doubled) {
        doubled = true;
        return '**';
      }
      return segment.includes('{') || segment.includes('}') ? '*' : segment.toLowerCase();
    });
  return `/${segments.join('/')}`;
}

export interface CoverageSuggestionFacts {
  scenarios: readonly CoverageScenario[];
  states: ReadonlyMap<FindingSource, CoverageSourceState>;
  /** A rota já tem uma regra de limite ligada (a API casa pelo caminho com curingas da regra). */
  routeCovered: (route: string) => boolean;
  /** Quantas regras `ioc_match` o cliente tem (ligadas ou não). */
  iocRules: number;
  /** As listas de IOCs, com os valores ainda válidos. */
  iocLists: readonly { id: string; name: string; active: number }[];
  /** As rotas de login declaradas e as vistas pelo motor do ALB, da mais importante para a menos. */
  loginRoutes: readonly string[];
  /** O último pedido de cada sugestão (pela trilha). */
  requests: ReadonlyMap<string, string>;
  verax: boolean;
}

/**
 * As sugestões para o cliente: a fonte que destrava mais cenários primeiro (a de outro provedor, só com a conta dele ou
 * para a Verax), depois as rotas de login sem limite próprio (só com o ALB ligado), as listas de IOCs vazias, a falta de
 * regra de IOC e, só para a equipe da Verax, os cenários ativos ainda em teste. Nada de cliente no código: tudo sai dos
 * fatos que a API lê do nó.
 */
export function coverageSuggestions(facts: CoverageSuggestionFacts): CoverageSuggestion[] {
  const suggestion = (
    key: string,
    fields: Partial<CoverageSuggestion> & Pick<CoverageSuggestion, 'kind'>,
  ): CoverageSuggestion => ({
    key,
    source: null,
    scenarios: [],
    route: null,
    list: null,
    requestedAt: facts.requests.get(key) ?? null,
    ...fields,
  });
  const suggestions: CoverageSuggestion[] = [];

  // Na ordem de FINDING_SOURCES; o sort é estável, então o empate fica nessa ordem.
  const unlocks = new Map<FindingSource, string[]>();
  for (const source of FINDING_SOURCES) {
    const state = facts.states.get(source) ?? 'missing';
    if (isCoverageSourceOn(state)) continue;
    if (!facts.verax && state === 'missing' && OTHER_PROVIDER_SOURCES.has(source)) continue;
    const target = SOURCE_SUGGESTION_OF[source] ?? source;
    const ids = unlocks.get(target) ?? [];
    for (const scenario of facts.scenarios) {
      if (
        !scenario.perCustomer &&
        scenario.situation === 'needs_source' &&
        scenario.sources.some((item) => item.source === source) &&
        !ids.includes(scenario.id)
      )
        ids.push(scenario.id);
    }
    if (ids.length > 0) unlocks.set(target, ids);
  }
  for (const [source, scenarios] of [...unlocks].sort((a, b) => b[1].length - a[1].length)) {
    suggestions.push(suggestion(`source:${source}`, { kind: 'enable_source', source, scenarios }));
  }

  if (isCoverageSourceOn(facts.states.get('alb') ?? 'missing')) {
    const seen = new Set<string>();
    for (const route of facts.loginRoutes) {
      if (seen.size >= MAX_ROUTE_SUGGESTIONS) break;
      if (seen.has(route) || !ROUTE_KEY.test(route) || facts.routeCovered(route)) continue;
      seen.add(route);
      suggestions.push(suggestion(`route:${route}`, { kind: 'route_without_rule', route }));
    }
  }

  for (const list of facts.iocLists) {
    if (list.active > 0) continue;
    suggestions.push(
      suggestion(`ioc-list:${list.id}`, { kind: 'ioc_list_empty', list: { id: list.id, name: list.name } }),
    );
  }
  if (facts.iocRules === 0) suggestions.push(suggestion('ioc-rule', { kind: 'ioc_rule_missing' }));

  if (facts.verax) {
    const testing = facts.scenarios
      .filter(
        (scenario) =>
          !scenario.perCustomer && scenario.situation === 'active' && scenario.state === 'em_teste',
      )
      .map((scenario) => scenario.id);
    if (testing.length > 0) {
      suggestions.push(suggestion('testing', { kind: 'scenarios_testing', scenarios: testing }));
    }
  }
  return suggestions;
}
