import { z } from 'zod';
import { withPagination } from './pagination.js';
import { authorSchema, plainText } from './protected-resources.js';

/**
 * Plano de correções e aceite de risco (08/12/2026). A Verax cria a ação de correção, dá a prioridade, o prazo e o mês do
 * plano; o administrador do cliente define o responsável e atualiza o status; o analista atualiza o status das ações em
 * que é o responsável. O plano de 12 meses é a mesma lista agrupada pelo mês-alvo. O cliente decide quais riscos aceita
 * (aceite de risco, com justificativa e validade de até 12 meses); o aceite vencido ou revogado devolve o risco à lista
 * de pendências. Quem pode o quê: `REMEDIATION_ROLES`, em `permissions.ts`.
 */

export const REMEDIATION_STATUSES = ['todo', 'in_progress', 'done', 'cancelled'] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

/** As que ainda pedem trabalho: só estas ficam atrasadas. */
export const REMEDIATION_OPEN_STATUSES: readonly RemediationStatus[] = ['todo', 'in_progress'];

export const REMEDIATION_PRIORITIES = ['critical', 'high', 'medium', 'low'] as const;
export type RemediationPriority = (typeof REMEDIATION_PRIORITIES)[number];

/**
 * De onde vem a ação: um achado da postura, um incidente, um risco do mapa de riscos, a revisão de acessos ou à mão
 * (`manual`, a única sem id de origem).
 */
export const REMEDIATION_ORIGINS = [
  'posture_finding',
  'incident',
  'risk',
  'access_review',
  'manual',
] as const;
export type RemediationOrigin = (typeof REMEDIATION_ORIGINS)[number];

/** O assunto de um aceite de risco: um achado da postura ou um risco do mapa de riscos. */
export const RISK_SUBJECT_KINDS = ['posture_finding', 'risk'] as const;
export type RiskSubjectKind = (typeof RISK_SUBJECT_KINDS)[number];

export const REMEDIATION_TITLE_MAX = 120;
export const REMEDIATION_DESCRIPTION_MAX = 1000;
/** A chave de um achado da postura leva o recurso inteiro (ARN): até 4.300 caracteres. */
export const REMEDIATION_SUBJECT_ID_MAX = 4300;
export const REMEDIATION_LABEL_MAX = 500;
export const REMEDIATION_NOTE_MAX = 500;
export const RISK_JUSTIFICATION_MAX = 1000;

/** Validade do aceite de risco, em meses: 6 se não informada, no máximo 12. */
export const RISK_ACCEPTANCE_DEFAULT_MONTHS = 6;
export const RISK_ACCEPTANCE_MAX_MONTHS = 12;

/** Quantos meses o plano mostra a partir do mês pedido (o atual, se nenhum). */
export const REMEDIATION_PLAN_MONTHS = 12;
/** Teto de ações numa resposta do plano e em cada lista do resumo do mês. */
export const REMEDIATION_PLAN_MAX_ACTIONS = 500;
export const REMEDIATION_SUMMARY_MAX_ITEMS = 50;
export const REMEDIATION_HISTORY_MAX = 200;

/** O fuso do produto: "hoje", o mês atual e o atraso são contados no horário de Brasília. */
export const REMEDIATION_TIME_ZONE = 'America/Sao_Paulo';

const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/;
export const remediationMonthSchema = z.string().regex(MONTH, { error: 'mês no formato AAAA-MM' });

/** A data de hoje (`AAAA-MM-DD`) no horário de Brasília. */
export function remediationToday(now: Date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: REMEDIATION_TIME_ZONE,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(now);
}

/** O mês atual (`AAAA-MM`) no horário de Brasília. */
export function remediationCurrentMonth(now: Date = new Date()): string {
  return remediationToday(now).slice(0, 7);
}

/** O mês `AAAA-MM` somado de `count` meses (negativo volta). */
export function addMonths(month: string, count: number): string {
  const [year = 0, index = 1] = month.split('-').map(Number);
  const total = year * 12 + (index - 1) + count;
  return `${Math.floor(total / 12)}-${String((total % 12) + 1).padStart(2, '0')}`;
}

/** Os `count` meses a partir de `from`, em ordem. */
export function monthsFrom(from: string, count: number = REMEDIATION_PLAN_MONTHS): string[] {
  return Array.from({ length: count }, (_, index) => addMonths(from, index));
}

/** Ação aberta com o prazo antes de hoje (no horário de Brasília). */
export function isRemediationOverdue(
  action: { status: RemediationStatus; dueDate: string },
  today: string = remediationToday(),
): boolean {
  return REMEDIATION_OPEN_STATUSES.includes(action.status) && action.dueDate < today;
}

/**
 * A chave estável de um achado da postura: conta, checagem, região e recurso. O id da linha muda a cada varredura; a
 * chave, não. É o `id` da origem de uma correção e do assunto de um aceite de risco (`kind: 'posture_finding'`).
 */
export function postureFindingKey(finding: {
  accountId: string;
  checkId: string;
  region: string;
  resource: string | null;
}): string {
  return [finding.accountId, finding.checkId, finding.region, finding.resource ?? ''].join('|');
}

/** Texto curto de uma linha (sem caracteres de controle), que pode ficar vazio. */
const optionalText = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .refine((value) => ![...value].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127), {
      error: 'caractere de controle não é permitido',
    });

const subjectId = z.string().trim().min(1).max(REMEDIATION_SUBJECT_ID_MAX);

/** A origem pedida na criação: a manual vem sem id; as outras, com o id estável do que originou a ação. */
export const remediationOriginInputSchema = z
  .strictObject({
    kind: z.enum(REMEDIATION_ORIGINS),
    id: subjectId.optional(),
    /** O nome do que originou a ação. Num achado da postura ou incidente do cliente, a API usa o que ela conhece. */
    label: plainText(REMEDIATION_LABEL_MAX).optional(),
  })
  .refine((origin) => (origin.kind === 'manual') === (origin.id === undefined), {
    error: 'a origem manual não tem id; as outras precisam do id',
    path: ['id'],
  });
export type RemediationOriginInput = z.infer<typeof remediationOriginInputSchema>;

/** `POST /v1/remediation-actions` (só a Verax): "criar ação a partir de {origem}". */
export const remediationActionCreateSchema = z.strictObject({
  title: plainText(REMEDIATION_TITLE_MAX),
  description: optionalText(REMEDIATION_DESCRIPTION_MAX).default(''),
  priority: z.enum(REMEDIATION_PRIORITIES),
  origin: remediationOriginInputSchema,
  dueDate: z.iso.date(),
  /** O mês do plano; sem informar, o mês do prazo. */
  targetMonth: remediationMonthSchema.optional(),
});
export type RemediationActionCreate = z.input<typeof remediationActionCreateSchema>;
export type RemediationActionCreateParsed = z.infer<typeof remediationActionCreateSchema>;

/** `PATCH /v1/remediation-actions/:id` (só a Verax): o que a Verax planeja. */
export const remediationActionUpdateSchema = z
  .strictObject({
    title: plainText(REMEDIATION_TITLE_MAX).optional(),
    description: optionalText(REMEDIATION_DESCRIPTION_MAX).optional(),
    priority: z.enum(REMEDIATION_PRIORITIES).optional(),
    dueDate: z.iso.date().optional(),
    targetMonth: remediationMonthSchema.optional(),
  })
  .refine((update) => Object.values(update).some((value) => value !== undefined), {
    error: 'informe ao menos um campo',
  });
export type RemediationActionUpdate = z.infer<typeof remediationActionUpdateSchema>;

/** `POST /v1/remediation-actions/:id/assignee` (administrador do cliente): o responsável, ou `null` para tirar. */
export const remediationAssigneeUpdateSchema = z.strictObject({
  assigneeId: z.string().min(1).max(64).nullable(),
});
export type RemediationAssigneeUpdate = z.infer<typeof remediationAssigneeUpdateSchema>;

/** `POST /v1/remediation-actions/:id/status`: o status novo e, se quiser, uma nota curta para o histórico. */
export const remediationStatusUpdateSchema = z.strictObject({
  status: z.enum(REMEDIATION_STATUSES),
  note: plainText(REMEDIATION_NOTE_MAX).optional(),
});
export type RemediationStatusUpdate = z.infer<typeof remediationStatusUpdateSchema>;

export const remediationActionListQuerySchema = withPagination({
  status: z.enum(REMEDIATION_STATUSES).optional(),
  /** Só as atrasadas. */
  overdue: z.enum(['true']).optional(),
  /** Só as de que a sessão é responsável. */
  mine: z.enum(['true']).optional(),
  /** As de uma origem (o botão "Criar correção" mostra as que já existem). */
  originKind: z.enum(REMEDIATION_ORIGINS).optional(),
  originId: subjectId.optional(),
});
export type RemediationActionListQuery = z.infer<typeof remediationActionListQuerySchema>;

export const remediationOriginSchema = z.strictObject({
  kind: z.enum(REMEDIATION_ORIGINS),
  id: z.string().nullable(),
  label: z.string().nullable(),
});
export type RemediationOriginRef = z.infer<typeof remediationOriginSchema>;

export const remediationActionSchema = z.strictObject({
  id: z.uuid(),
  title: z.string(),
  description: z.string(),
  priority: z.enum(REMEDIATION_PRIORITIES),
  origin: remediationOriginSchema,
  assignee: authorSchema.nullable(),
  dueDate: z.iso.date(),
  targetMonth: remediationMonthSchema,
  status: z.enum(REMEDIATION_STATUSES),
  /** Aberta e com o prazo antes de hoje (horário de Brasília). */
  overdue: z.boolean(),
  completedAt: z.iso.datetime().nullable(),
  createdBy: authorSchema.nullable(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});
export type RemediationAction = z.infer<typeof remediationActionSchema>;

export const REMEDIATION_EVENT_KINDS = ['created', 'planned', 'assigned', 'status'] as const;
export type RemediationEventKind = (typeof REMEDIATION_EVENT_KINDS)[number];

export const REMEDIATION_CHANGE_FIELDS = [
  'title',
  'description',
  'priority',
  'dueDate',
  'targetMonth',
  'assignee',
  'status',
] as const;
export type RemediationChangeField = (typeof REMEDIATION_CHANGE_FIELDS)[number];

/** Uma mudança no histórico: o campo, o valor de antes e o novo (o responsável pelo nome). */
export const remediationChangeSchema = z.strictObject({
  field: z.enum(REMEDIATION_CHANGE_FIELDS),
  from: z.string().max(REMEDIATION_DESCRIPTION_MAX).nullable(),
  to: z.string().max(REMEDIATION_DESCRIPTION_MAX).nullable(),
});
export type RemediationChange = z.infer<typeof remediationChangeSchema>;

export const remediationEventSchema = z.strictObject({
  id: z.uuid(),
  at: z.iso.datetime(),
  actor: authorSchema.nullable(),
  kind: z.enum(REMEDIATION_EVENT_KINDS),
  changes: z.array(remediationChangeSchema).max(REMEDIATION_CHANGE_FIELDS.length),
  note: z.string().nullable(),
});
export type RemediationEvent = z.infer<typeof remediationEventSchema>;

/** `GET /v1/remediation-actions/:id`: a ação com o histórico, do mais recente ao mais antigo. */
export const remediationActionDetailSchema = z.strictObject({
  ...remediationActionSchema.shape,
  history: z.array(remediationEventSchema).max(REMEDIATION_HISTORY_MAX),
});
export type RemediationActionDetail = z.infer<typeof remediationActionDetailSchema>;

/** Quem pode ser responsável: os usuários ativos do cliente (`GET /v1/remediation-actions/assignees`). */
export const remediationAssigneeListSchema = z.strictObject({
  items: z.array(authorSchema).max(500),
});
export type RemediationAssigneeList = z.infer<typeof remediationAssigneeListSchema>;

/** `GET /v1/remediation-plan?from=AAAA-MM`: o plano de 12 meses. */
export const remediationPlanQuerySchema = z.strictObject({
  from: remediationMonthSchema.optional(),
});
export type RemediationPlanQuery = z.infer<typeof remediationPlanQuerySchema>;

export const remediationPlanSchema = z.strictObject({
  /** O primeiro mês do plano (o atual, se não pedido). */
  from: remediationMonthSchema,
  /** Os 12 meses, em ordem, cada um com as ações dele (canceladas ficam fora), da mais prioritária para a menos. */
  months: z
    .array(
      z.strictObject({
        month: remediationMonthSchema,
        actions: z.array(remediationActionSchema).max(REMEDIATION_PLAN_MAX_ACTIONS),
      }),
    )
    .length(REMEDIATION_PLAN_MONTHS),
  /** Ações ainda abertas de meses antes do primeiro: atrasaram e ficam no topo. */
  carriedOver: z.array(remediationActionSchema).max(REMEDIATION_PLAN_MAX_ACTIONS),
});
export type RemediationPlan = z.infer<typeof remediationPlanSchema>;

// ---------------------------------------------------------------------------------------------------------------------
// Aceite de risco
// ---------------------------------------------------------------------------------------------------------------------

export const riskSubjectSchema = z.strictObject({
  kind: z.enum(RISK_SUBJECT_KINDS),
  id: subjectId,
  /** O nome do risco quando foi aceito (o título do achado ou do risco do mapa). */
  label: plainText(REMEDIATION_LABEL_MAX),
});
export type RiskSubject = z.infer<typeof riskSubjectSchema>;

/** `POST /v1/risk-acceptances` (só o administrador do cliente): "aceitar risco de {kind, id}". */
export const riskAcceptanceCreateSchema = z.strictObject({
  subject: riskSubjectSchema,
  justification: plainText(RISK_JUSTIFICATION_MAX),
  validityMonths: z
    .number()
    .int()
    .min(1)
    .max(RISK_ACCEPTANCE_MAX_MONTHS)
    .default(RISK_ACCEPTANCE_DEFAULT_MONTHS),
});
export type RiskAcceptanceCreate = z.input<typeof riskAcceptanceCreateSchema>;
export type RiskAcceptanceCreateParsed = z.infer<typeof riskAcceptanceCreateSchema>;

export const RISK_ACCEPTANCE_STATES = ['active', 'expired', 'revoked'] as const;
export type RiskAcceptanceState = (typeof RISK_ACCEPTANCE_STATES)[number];

export const riskAcceptanceListQuerySchema = withPagination({
  kind: z.enum(RISK_SUBJECT_KINDS).optional(),
  state: z.enum(RISK_ACCEPTANCE_STATES).optional(),
  subjectId: subjectId.optional(),
});
export type RiskAcceptanceListQuery = z.infer<typeof riskAcceptanceListQuerySchema>;

export const riskAcceptanceSchema = z.strictObject({
  id: z.uuid(),
  subject: z.strictObject({ kind: z.enum(RISK_SUBJECT_KINDS), id: z.string(), label: z.string() }),
  justification: z.string(),
  acceptedBy: authorSchema.nullable(),
  acceptedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  revokedAt: z.iso.datetime().nullable(),
  revokedBy: authorSchema.nullable(),
  /** Vencido ou revogado, o risco volta a ficar aberto. */
  state: z.enum(RISK_ACCEPTANCE_STATES),
});
export type RiskAcceptance = z.infer<typeof riskAcceptanceSchema>;

/** A situação de um aceite numa data. */
export function riskAcceptanceState(
  acceptance: { expiresAt: string | Date; revokedAt: string | Date | null },
  now: Date = new Date(),
): RiskAcceptanceState {
  if (acceptance.revokedAt !== null && new Date(acceptance.revokedAt) <= now) return 'revoked';
  return new Date(acceptance.expiresAt) > now ? 'active' : 'expired';
}

/**
 * `GET /v1/risk-acceptances/posture`: os achados da postura aceitos na última varredura de cada conta. Por conta, quantos
 * reprovaram e quantos estão aceitos (saem das pendências); e o aceite de cada achado aceito, pela chave
 * (`postureFindingKey`), para a tela mostrar "aceito até …".
 */
export const postureAcceptancesSchema = z.strictObject({
  accounts: z
    .array(
      z.strictObject({
        accountId: z.string().max(32),
        failed: z.number().int().min(0),
        accepted: z.number().int().min(0),
      }),
    )
    .max(200),
  items: z
    .array(z.strictObject({ key: z.string(), acceptance: riskAcceptanceSchema }))
    .max(REMEDIATION_PLAN_MAX_ACTIONS),
});
export type PostureAcceptances = z.infer<typeof postureAcceptancesSchema>;

// ---------------------------------------------------------------------------------------------------------------------
// Resumo do mês (relatório executivo)
// ---------------------------------------------------------------------------------------------------------------------

/** `GET /v1/remediation-summary?month=AAAA-MM`: o resumo do mês (o atual, se não pedido). */
export const remediationSummaryQuerySchema = z.strictObject({
  month: remediationMonthSchema.optional(),
});
export type RemediationSummaryQuery = z.infer<typeof remediationSummaryQuerySchema>;

const summaryList = <T extends z.ZodType>(item: T) =>
  z.strictObject({
    count: z.number().int().min(0),
    /** Até 50, das mais prioritárias para as menos. */
    items: z.array(item).max(REMEDIATION_SUMMARY_MAX_ITEMS),
  });

/**
 * O resumo do mês para o relatório executivo. A referência é o fim do mês (ou agora, no mês corrente): feitas no mês,
 * atrasadas na referência, próximas (abertas com prazo nos 30 dias seguintes) e os aceites de risco em vigor nela. O
 * status é o de hoje: uma ação atrasada no fim de um mês passado e feita depois conta como feita, não como atrasada.
 */
export const remediationSummarySchema = z.strictObject({
  month: remediationMonthSchema,
  /** A data de referência (`AAAA-MM-DD`). */
  asOf: z.iso.date(),
  /** Abertas (a fazer e em andamento) hoje, de qualquer mês. */
  open: z.number().int().min(0),
  done: summaryList(remediationActionSchema),
  overdue: summaryList(remediationActionSchema),
  upcoming: summaryList(remediationActionSchema),
  acceptances: summaryList(riskAcceptanceSchema),
});
export type RemediationSummary = z.infer<typeof remediationSummarySchema>;
