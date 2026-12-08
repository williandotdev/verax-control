import { z } from 'zod';
import { CSF_FUNCTIONS, MATURITY_ASSESSMENT_KINDS, maturityFunctionScoreSchema } from './maturity.js';
import { POSTURE_CHECK_ID } from './posture.js';

/**
 * Mapa de riscos do cliente (playbook do vCISO: "no início, mapa de riscos"; "a cada trimestre, revisão do mapa de
 * riscos"). A equipe da Verax registra e edita os riscos; o cliente vê e comenta. Cada risco tem probabilidade e impacto
 * de 1 a 5, e o nível sai do produto dos dois (a matriz 5×5). A revisão trimestral registra quem revisou, quando e o que
 * mudou desde a revisão anterior; passados 90 dias, a revisão vence.
 */

export const RISK_CATEGORIES = [
  'access',
  'data',
  'cloud',
  'application',
  'third_party',
  'compliance',
  'continuity',
  'people',
] as const;
export type RiskCategory = (typeof RISK_CATEGORIES)[number];

export const RISK_CATEGORY_LABELS: Readonly<Record<RiskCategory, string>> = {
  access: 'Acessos e identidades',
  data: 'Dados',
  cloud: 'Infraestrutura cloud',
  application: 'Aplicações',
  third_party: 'Fornecedores',
  compliance: 'Conformidade',
  continuity: 'Continuidade',
  people: 'Pessoas e processos',
};

export const RISK_TREATMENTS = ['mitigate', 'accept', 'transfer', 'avoid'] as const;
export type RiskTreatment = (typeof RISK_TREATMENTS)[number];

export const RISK_TREATMENT_LABELS: Readonly<Record<RiskTreatment, string>> = {
  mitigate: 'Mitigar',
  accept: 'Aceitar',
  transfer: 'Transferir',
  avoid: 'Evitar',
};

export const RISK_STATUSES = ['open', 'in_treatment', 'monitoring', 'closed'] as const;
export type RiskStatus = (typeof RISK_STATUSES)[number];

export const RISK_STATUS_LABELS: Readonly<Record<RiskStatus, string>> = {
  open: 'Aberto',
  in_treatment: 'Em tratamento',
  monitoring: 'Monitorado',
  closed: 'Encerrado',
};

export const RISK_LEVELS = ['low', 'medium', 'high', 'critical'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export const RISK_LEVEL_LABELS: Readonly<Record<RiskLevel, string>> = {
  low: 'Baixo',
  medium: 'Médio',
  high: 'Alto',
  critical: 'Crítico',
};

/** A escala de probabilidade e de impacto. */
export const RISK_SCALE = [1, 2, 3, 4, 5] as const;
export const RISK_PROBABILITY_LABELS: readonly string[] = [
  'Muito baixa',
  'Baixa',
  'Média',
  'Alta',
  'Muito alta',
];
export const RISK_IMPACT_LABELS: readonly string[] = ['Muito baixo', 'Baixo', 'Médio', 'Alto', 'Muito alto'];

/** Probabilidade × impacto (1 a 25) em nível: até 4 baixo, até 9 médio, até 16 alto, acima crítico. */
export function riskLevel(probability: number, impact: number): RiskLevel {
  const score = probability * impact;
  if (score <= 4) return 'low';
  if (score <= 9) return 'medium';
  if (score <= 16) return 'high';
  return 'critical';
}

export const RISK_SOURCE_KINDS = ['manual', 'posture'] as const;
export type RiskSourceKind = (typeof RISK_SOURCE_KINDS)[number];

const scale = z.int().min(1).max(5);
const title = z.string().trim().min(3, { error: 'Escreva um título' }).max(120);
const description = z.string().trim().max(1000);
const owner = z.string().trim().min(2, { error: 'Diga quem responde pelo risco' }).max(120);

export const riskSourceSchema = z.strictObject({
  kind: z.enum(RISK_SOURCE_KINDS),
  /** A checagem da postura que originou o risco (`posture`); null no risco registrado à mão. */
  ref: z.string().max(160).nullable(),
});
export type RiskSource = z.infer<typeof riskSourceSchema>;

export const riskSchema = z.strictObject({
  id: z.uuid(),
  title: z.string().max(120),
  description: z.string().max(1000),
  category: z.enum(RISK_CATEGORIES),
  probability: scale,
  impact: scale,
  /** Probabilidade × impacto. */
  score: z.int().min(1).max(25),
  level: z.enum(RISK_LEVELS),
  /** Quem responde pelo risco no cliente (nome ou função). */
  owner: z.string().max(120),
  treatment: z.enum(RISK_TREATMENTS),
  status: z.enum(RISK_STATUSES),
  source: riskSourceSchema,
  commentCount: z.int().min(0),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});
export type Risk = z.infer<typeof riskSchema>;

/** Até quantos riscos um cliente tem no mapa (o registro é curto por natureza). */
export const RISK_LIMIT = 300;

export const riskListSchema = z.strictObject({ items: z.array(riskSchema).max(RISK_LIMIT) });
export type RiskList = z.infer<typeof riskListSchema>;

/** `POST /v1/risks`: a Verax registra o risco; da postura, com a checagem de origem. */
export const riskCreateSchema = z.strictObject({
  title,
  description: description.default(''),
  category: z.enum(RISK_CATEGORIES),
  probability: scale,
  impact: scale,
  owner,
  treatment: z.enum(RISK_TREATMENTS),
  status: z.enum(RISK_STATUSES).default('open'),
  /** A checagem da postura que originou a sugestão confirmada. */
  postureCheckId: z.string().regex(POSTURE_CHECK_ID).optional(),
});
export type RiskCreate = z.input<typeof riskCreateSchema>;
export type RiskCreateParsed = z.output<typeof riskCreateSchema>;

/** `PATCH /v1/risks/:id`: só o que mudou, ao menos um campo. */
export const riskUpdateSchema = z
  .strictObject({
    title: title.optional(),
    description: description.optional(),
    category: z.enum(RISK_CATEGORIES).optional(),
    probability: scale.optional(),
    impact: scale.optional(),
    owner: owner.optional(),
    treatment: z.enum(RISK_TREATMENTS).optional(),
    status: z.enum(RISK_STATUSES).optional(),
  })
  .refine((value) => Object.values(value).some((field) => field !== undefined), {
    error: 'Nada para alterar',
  });
export type RiskUpdate = z.infer<typeof riskUpdateSchema>;

export const RISK_COMMENT_AUTHORS = ['verax', 'client'] as const;

export const riskCommentSchema = z.strictObject({
  id: z.uuid(),
  body: z.string().max(1000),
  author: z.string().max(120),
  /** A equipe da Verax ou o próprio cliente. */
  authorSide: z.enum(RISK_COMMENT_AUTHORS),
  createdAt: z.iso.datetime(),
});
export type RiskComment = z.infer<typeof riskCommentSchema>;

export const RISK_COMMENT_LIMIT = 100;

export const riskCommentListSchema = z.strictObject({
  items: z.array(riskCommentSchema).max(RISK_COMMENT_LIMIT),
});
export type RiskCommentList = z.infer<typeof riskCommentListSchema>;

export const riskCommentCreateSchema = z.strictObject({
  body: z.string().trim().min(1, { error: 'Escreva o comentário' }).max(1000),
});
export type RiskCommentCreate = z.infer<typeof riskCommentCreateSchema>;

/** Uma sugestão de risco a partir de uma checagem crítica ou alta reprovada na última varredura da postura. */
export const riskSuggestionSchema = z.strictObject({
  checkId: z.string().regex(POSTURE_CHECK_ID),
  checkTitle: z.string().max(500),
  severity: z.enum(['critical', 'high']),
  /** Quantas reprovações (recursos) a checagem tem nas contas. */
  failures: z.int().min(1),
  accounts: z.int().min(1),
  suggested: z.strictObject({
    title: z.string().max(120),
    description: z.string().max(1000),
    category: z.enum(RISK_CATEGORIES),
    probability: scale,
    impact: scale,
    treatment: z.enum(RISK_TREATMENTS),
  }),
});
export type RiskSuggestion = z.infer<typeof riskSuggestionSchema>;

export const RISK_SUGGESTION_LIMIT = 30;

export const riskSuggestionListSchema = z.strictObject({
  items: z.array(riskSuggestionSchema).max(RISK_SUGGESTION_LIMIT),
});
export type RiskSuggestionList = z.infer<typeof riskSuggestionListSchema>;

/** A sugestão de um achado da postura: crítico vira probabilidade 4 e impacto 5; alto, 3 e 4. */
export function suggestRiskFromPosture(input: {
  checkId: string;
  title: string;
  severity: 'critical' | 'high';
  failures: number;
  accounts: number;
  risk: string | null;
}): RiskSuggestion {
  const critical = input.severity === 'critical';
  const resources = input.failures === 1 ? '1 recurso' : `${input.failures} recursos`;
  const accounts = input.accounts === 1 ? '1 conta' : `${input.accounts} contas`;
  const why = input.risk?.trim() ? ` ${input.risk.trim()}` : '';
  return {
    checkId: input.checkId,
    checkTitle: input.title.slice(0, 500),
    severity: input.severity,
    failures: input.failures,
    accounts: input.accounts,
    suggested: {
      title: input.title.slice(0, 120),
      description: `Achado da postura cloud em ${resources} (${accounts}).${why}`.slice(0, 1000),
      category: postureCategory(input.checkId),
      probability: critical ? 4 : 3,
      impact: critical ? 5 : 4,
      treatment: 'mitigate',
    },
  };
}

/** A categoria provável de uma checagem da postura, pelo serviço no nome dela. */
export function postureCategory(checkId: string): RiskCategory {
  if (/^(iam|sso|organizations|accessanalyzer)_/.test(checkId)) return 'access';
  if (/^(s3|rds|dynamodb|kms|secretsmanager|backup|glacier|efs)_/.test(checkId)) return 'data';
  if (/^(apigateway|lambda|cloudfront|elb|elbv2|wafv2|waf)_/.test(checkId)) return 'application';
  return 'cloud';
}

// --- Revisão trimestral ---

export const RISK_REVIEW_INTERVAL_DAYS = 90;
const DAY_MS = 24 * 60 * 60 * 1000;

export const riskReviewStatusSchema = z.strictObject({
  lastReviewedAt: z.iso.datetime().nullable(),
  /** Quando a próxima revisão vence; null sem risco nenhum registrado. */
  dueAt: z.iso.datetime().nullable(),
  overdue: z.boolean(),
});
export type RiskReviewStatus = z.infer<typeof riskReviewStatusSchema>;

/**
 * A situação da revisão: 90 dias depois da última; sem revisão, 90 dias depois do primeiro risco registrado (o mapa
 * novo também pede a primeira revisão). Sem risco e sem revisão, nada vence.
 */
export function riskReviewStatus(
  lastReviewedAt: Date | null,
  firstRiskAt: Date | null,
  now: Date,
): RiskReviewStatus {
  const base = lastReviewedAt ?? firstRiskAt;
  if (base === null) return { lastReviewedAt: null, dueAt: null, overdue: false };
  const due = new Date(base.getTime() + RISK_REVIEW_INTERVAL_DAYS * DAY_MS);
  return {
    lastReviewedAt: lastReviewedAt?.toISOString() ?? null,
    dueAt: due.toISOString(),
    overdue: now.getTime() > due.getTime(),
  };
}

/** O retrato de um risco guardado em cada revisão, para a seguinte dizer o que mudou. */
export const riskSnapshotSchema = z.strictObject({
  id: z.uuid(),
  title: z.string().max(120),
  probability: scale,
  impact: scale,
  owner: z.string().max(120),
  treatment: z.enum(RISK_TREATMENTS),
  status: z.enum(RISK_STATUSES),
});
export type RiskSnapshot = z.infer<typeof riskSnapshotSchema>;

export const RISK_REVIEW_FIELDS = ['title', 'probability', 'impact', 'owner', 'treatment', 'status'] as const;
export type RiskReviewField = (typeof RISK_REVIEW_FIELDS)[number];

export const RISK_REVIEW_FIELD_LABELS: Readonly<Record<RiskReviewField, string>> = {
  title: 'Título',
  probability: 'Probabilidade',
  impact: 'Impacto',
  owner: 'Responsável',
  treatment: 'Tratamento',
  status: 'Situação',
};

export const riskReviewChangeSchema = z.strictObject({
  riskId: z.uuid(),
  title: z.string().max(120),
  change: z.enum(['added', 'removed', 'updated']),
  fields: z.array(
    z.strictObject({
      field: z.enum(RISK_REVIEW_FIELDS),
      before: z.union([z.string().max(120), z.int()]),
      after: z.union([z.string().max(120), z.int()]),
    }),
  ),
});
export type RiskReviewChange = z.infer<typeof riskReviewChangeSchema>;

/**
 * O que mudou entre duas revisões: o risco novo, o que saiu do mapa e, em cada um que ficou, os campos que mudaram. Na
 * ordem do mapa atual; os que saíram, no fim.
 */
export function riskReviewChanges(
  previous: readonly RiskSnapshot[],
  current: readonly RiskSnapshot[],
): RiskReviewChange[] {
  const before = new Map(previous.map((risk) => [risk.id, risk]));
  const now = new Set(current.map((risk) => risk.id));
  const changes: RiskReviewChange[] = [];
  for (const risk of current) {
    const old = before.get(risk.id);
    if (old === undefined) {
      changes.push({ riskId: risk.id, title: risk.title, change: 'added', fields: [] });
      continue;
    }
    const fields = RISK_REVIEW_FIELDS.flatMap((field) =>
      old[field] === risk[field] ? [] : [{ field, before: old[field], after: risk[field] }],
    );
    if (fields.length > 0) changes.push({ riskId: risk.id, title: risk.title, change: 'updated', fields });
  }
  for (const risk of previous) {
    if (!now.has(risk.id))
      changes.push({ riskId: risk.id, title: risk.title, change: 'removed', fields: [] });
  }
  return changes;
}

export const riskReviewSchema = z.strictObject({
  id: z.uuid(),
  reviewedAt: z.iso.datetime(),
  reviewedBy: z.string().max(120).nullable(),
  note: z.string().max(1000).nullable(),
  /** Quantos riscos o mapa tinha na revisão (os encerrados contam). */
  riskCount: z.int().min(0),
  changes: z.array(riskReviewChangeSchema).max(RISK_LIMIT * 2),
});
export type RiskReview = z.infer<typeof riskReviewSchema>;

export const RISK_REVIEW_HISTORY_LIMIT = 20;

export const riskReviewListSchema = z.strictObject({
  items: z.array(riskReviewSchema).max(RISK_REVIEW_HISTORY_LIMIT),
  status: riskReviewStatusSchema,
});
export type RiskReviewList = z.infer<typeof riskReviewListSchema>;

export const riskReviewCreateSchema = z.strictObject({
  note: z.string().trim().max(1000).optional(),
});
export type RiskReviewCreate = z.infer<typeof riskReviewCreateSchema>;

// --- Resumo para o relatório executivo ---

/** Uma célula da matriz com risco: probabilidade, impacto e quantos riscos em aberto. */
export const riskCellSchema = z.strictObject({
  probability: scale,
  impact: scale,
  count: z.int().min(1),
});
export type RiskCell = z.infer<typeof riskCellSchema>;

/** As células da matriz com a contagem dos riscos que não foram encerrados (só as que têm algum). */
export function riskCells(risks: readonly Pick<Risk, 'probability' | 'impact' | 'status'>[]): RiskCell[] {
  const counts = new Map<string, RiskCell>();
  for (const risk of risks) {
    if (risk.status === 'closed') continue;
    const key = `${risk.probability}:${risk.impact}`;
    const cell = counts.get(key) ?? { probability: risk.probability, impact: risk.impact, count: 0 };
    cell.count += 1;
    counts.set(key, cell);
  }
  return [...counts.values()].sort((a, b) => b.probability - a.probability || b.impact - a.impact);
}

export function risksByLevel(
  risks: readonly Pick<Risk, 'probability' | 'impact' | 'status'>[],
): Record<RiskLevel, number> {
  const counts: Record<RiskLevel, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const risk of risks) {
    if (risk.status === 'closed') continue;
    counts[riskLevel(risk.probability, risk.impact)] += 1;
  }
  return counts;
}

/**
 * `GET /v1/risk-map/summary`: o que o relatório executivo mensal usa. A nota por função do diagnóstico mais recente, os
 * riscos em aberto por nível e por célula da matriz e a data da última revisão do mapa.
 */
export const riskMapSummarySchema = z.strictObject({
  maturity: z
    .strictObject({
      assessedAt: z.iso.datetime(),
      kind: z.enum(MATURITY_ASSESSMENT_KINDS),
      overall: z.number().min(0).max(5),
      scores: z.array(maturityFunctionScoreSchema).length(CSF_FUNCTIONS.length),
    })
    .nullable(),
  risks: z.strictObject({
    /** Os que não foram encerrados. */
    open: z.int().min(0),
    byLevel: z.strictObject({
      low: z.int().min(0),
      medium: z.int().min(0),
      high: z.int().min(0),
      critical: z.int().min(0),
    }),
    cells: z.array(riskCellSchema).max(25),
  }),
  review: riskReviewStatusSchema,
});
export type RiskMapSummary = z.infer<typeof riskMapSummarySchema>;
