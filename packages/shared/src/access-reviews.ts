import { z } from 'zod';

/**
 * Revisão trimestral dos acessos privilegiados (promessa do playbook: "a cada trimestre, revisão dos acessos
 * privilegiados"). Uma campanha por vez: no início, a API tira uma foto das identidades privilegiadas que o produto já
 * lê (o inventário da AWS, os alertas de permissão de administrador da AWS e da Cloudflare e os administradores do
 * painel); o administrador do cliente marca cada uma como "manter" (com justificativa curta) ou "remover"; ao concluir,
 * ficam quem concluiu e quando, e a próxima vence em 90 dias.
 *
 * O produto só lê: "remover" é a decisão do cliente, registrada para a correção, nunca uma ação na conta dele. Da
 * identidade fica só o mínimo (tipo, conta, ARN ou nome e o motivo do privilégio), nunca o evento do log.
 */

/** A próxima revisão vence este tempo depois da última concluída. */
export const ACCESS_REVIEW_INTERVAL_DAYS = 90;
/** Faltando este tempo para vencer, a tela já lembra. */
export const ACCESS_REVIEW_DUE_SOON_DAYS = 14;
/** O alerta de uso da root conta se for desta janela (a mesma do vencimento). */
export const ACCESS_REVIEW_ROOT_USE_DAYS = 90;
/** As concessões de administrador vistas nos alertas desta janela entram na foto. */
export const ACCESS_REVIEW_GRANT_DAYS = 365;
/** Teto de identidades numa revisão (a foto corta o excesso e registra a lacuna). */
export const MAX_ACCESS_REVIEW_ITEMS = 500;
export const MAX_ACCESS_REVIEW_JUSTIFICATION = 280;
/** Revisões devolvidas no histórico. */
export const MAX_ACCESS_REVIEW_HISTORY = 20;

export const ACCESS_REVIEW_STATUSES = ['in_progress', 'completed'] as const;
export type AccessReviewStatus = (typeof ACCESS_REVIEW_STATUSES)[number];

export const ACCESS_REVIEW_STATUS_LABELS: Readonly<Record<AccessReviewStatus, string>> = {
  in_progress: 'Em andamento',
  completed: 'Concluída',
};

/** O tipo da identidade: a root de uma conta AWS, um usuário, papel ou grupo do IAM, um administrador do painel. */
export const ACCESS_IDENTITY_KINDS = [
  'aws_root',
  'iam_user',
  'iam_role',
  'iam_group',
  'cloudflare_member',
  'panel_admin',
] as const;
export type AccessIdentityKind = (typeof ACCESS_IDENTITY_KINDS)[number];

export const ACCESS_IDENTITY_KIND_LABELS: Readonly<Record<AccessIdentityKind, string>> = {
  aws_root: 'Root da AWS',
  iam_user: 'Usuário IAM',
  iam_role: 'Papel IAM',
  iam_group: 'Grupo IAM',
  cloudflare_member: 'Membro Cloudflare',
  panel_admin: 'Administrador do painel',
};

/** De onde veio a identidade (a origem que o cliente procura para corrigir). */
export function accessIdentitySource(kind: AccessIdentityKind): 'aws' | 'cloudflare' | 'panel' {
  if (kind === 'panel_admin') return 'panel';
  if (kind === 'cloudflare_member') return 'cloudflare';
  return 'aws';
}

/**
 * Por que a identidade é privilegiada ou arriscada. As de "concessão" vêm dos alertas (o produto não lê as políticas do
 * IAM nem os membros da Cloudflare: ver `ACCESS_REVIEW_GAPS`); as outras, do inventário e do cadastro do painel.
 */
export const ACCESS_REASONS = [
  'root_account',
  'root_used',
  'root_without_mfa',
  'root_access_keys',
  'admin_granted',
  'iam_full_granted',
  'console_without_mfa',
  'old_access_key',
  'unused_access_key',
  'cloudflare_admin_granted',
  'panel_admin',
  'panel_without_mfa',
] as const;
export type AccessReason = (typeof ACCESS_REASONS)[number];

export const ACCESS_REASON_LABELS: Readonly<Record<AccessReason, string>> = {
  root_account: 'Conta root',
  root_used: 'Root usada nos últimos 90 dias',
  root_without_mfa: 'Root sem MFA',
  root_access_keys: 'Root com chave de acesso',
  admin_granted: 'Recebeu acesso de administrador',
  iam_full_granted: 'Recebeu IAM total',
  console_without_mfa: 'Console sem MFA',
  old_access_key: 'Chave com mais de 90 dias',
  unused_access_key: 'Chave sem uso há 90 dias',
  cloudflare_admin_granted: 'Recebeu papel de administrador',
  panel_admin: 'Administrador do painel',
  panel_without_mfa: 'Sem MFA',
};

export const ACCESS_DECISIONS = ['keep', 'remove'] as const;
export type AccessDecision = (typeof ACCESS_DECISIONS)[number];

export const ACCESS_DECISION_LABELS: Readonly<Record<AccessDecision, string>> = {
  keep: 'Manter',
  remove: 'Remover',
};

/**
 * O que a foto não alcança, para o cliente e para a Verax saberem o tamanho da revisão:
 * - `iam_policies_not_read`: o papel de leitura não lê as políticas do IAM (`ListAttachedUserPolicies`, `ListRoles`,
 *   `GetAccountAuthorizationDetails`): usuários e papéis com acesso de administrador só entram quando a concessão foi
 *   vista no CloudTrail;
 * - `credential_report_not_read`: sem o relatório de credenciais (`GenerateCredentialReport`), o último login da root e
 *   das senhas não é lido; o uso da root vem só dos alertas;
 * - `cloudflare_members_not_read`: os membros da conta Cloudflare não são listados; só a concessão de administrador vista
 *   na auditoria entra;
 * - `aws_inventory_missing`, `aws_iam_refused`, `aws_iam_truncated`: numa conta AWS, o inventário ainda não rodou, a AWS
 *   recusou a leitura do IAM ou a lista passou do teto;
 * - `items_truncated`: a foto passou de `MAX_ACCESS_REVIEW_ITEMS`.
 */
export const ACCESS_REVIEW_GAPS = [
  'iam_policies_not_read',
  'credential_report_not_read',
  'cloudflare_members_not_read',
  'aws_inventory_missing',
  'aws_iam_refused',
  'aws_iam_truncated',
  'items_truncated',
] as const;
export type AccessReviewGapCode = (typeof ACCESS_REVIEW_GAPS)[number];

export const ACCESS_REVIEW_GAP_LABELS: Readonly<Record<AccessReviewGapCode, string>> = {
  iam_policies_not_read:
    'As políticas do IAM não são lidas: administradores só aparecem quando a concessão foi vista no CloudTrail.',
  credential_report_not_read:
    'O relatório de credenciais do IAM não é lido: o uso da root vem só dos alertas.',
  cloudflare_members_not_read:
    'Os membros da conta Cloudflare não são listados: só a concessão de administrador vista na auditoria.',
  aws_inventory_missing: 'Conta AWS ainda sem inventário.',
  aws_iam_refused: 'A AWS recusou a leitura do IAM nesta conta.',
  aws_iam_truncated: 'O IAM desta conta passou do teto de itens do inventário.',
  items_truncated: `A revisão passou de ${MAX_ACCESS_REVIEW_ITEMS} identidades; as demais ficaram de fora.`,
};

const ACCOUNT_REF = /^[A-Za-z0-9._:-]{1,64}$/;

/** Uma lacuna gravada: o código e, quando é de uma conta, a conta (`aws_iam_refused:111111111111`). */
export const accessReviewGapSchema = z.strictObject({
  code: z.enum(ACCESS_REVIEW_GAPS),
  accountId: z.string().regex(ACCOUNT_REF).nullable(),
});
export type AccessReviewGap = z.infer<typeof accessReviewGapSchema>;

export function accessReviewGapValue(gap: AccessReviewGap): string {
  return gap.accountId === null ? gap.code : `${gap.code}:${gap.accountId}`;
}

/** O valor gravado de volta na lacuna; fora do formato, `null` (não vai para a tela). */
export function parseAccessReviewGap(value: string): AccessReviewGap | null {
  const at = value.indexOf(':');
  const parsed = accessReviewGapSchema.safeParse(
    at < 0 ? { code: value, accountId: null } : { code: value.slice(0, at), accountId: value.slice(at + 1) },
  );
  return parsed.success ? parsed.data : null;
}

const personSchema = z.strictObject({ id: z.string().nullable(), name: z.string().max(120) });
export type AccessReviewPerson = z.infer<typeof personSchema>;

export const accessReviewItemSchema = z.strictObject({
  id: z.uuid(),
  kind: z.enum(ACCESS_IDENTITY_KINDS),
  /** A conta AWS ou Cloudflare; nulo no administrador do painel. */
  accountId: z.string().max(64).nullable(),
  /** O ARN, o e-mail do painel ou o recurso da Cloudflare: o que o cliente procura para corrigir. */
  identifier: z.string().max(512),
  /** O nome curto para a tela. */
  label: z.string().max(256),
  reasons: z.array(z.enum(ACCESS_REASONS)).max(ACCESS_REASONS.length),
  decision: z.enum(ACCESS_DECISIONS).nullable(),
  justification: z.string().max(MAX_ACCESS_REVIEW_JUSTIFICATION).nullable(),
  decidedAt: z.iso.datetime().nullable(),
  decidedBy: personSchema.nullable(),
});
export type AccessReviewItem = z.infer<typeof accessReviewItemSchema>;

const counts = {
  total: z.int().min(0),
  decided: z.int().min(0),
  keep: z.int().min(0),
  remove: z.int().min(0),
};

export const accessReviewSummarySchema = z.strictObject({
  id: z.uuid(),
  status: z.enum(ACCESS_REVIEW_STATUSES),
  startedAt: z.iso.datetime(),
  startedBy: personSchema.nullable(),
  completedAt: z.iso.datetime().nullable(),
  completedBy: personSchema.nullable(),
  ...counts,
});
export type AccessReviewSummary = z.infer<typeof accessReviewSummarySchema>;

/** `GET /v1/access-reviews/:id` e a resposta de iniciar e concluir: a revisão com a foto inteira. */
export const accessReviewSchema = z.strictObject({
  ...accessReviewSummarySchema.shape,
  gaps: z.array(accessReviewGapSchema).max(200),
  items: z.array(accessReviewItemSchema).max(MAX_ACCESS_REVIEW_ITEMS),
});
export type AccessReview = z.infer<typeof accessReviewSchema>;

/** `GET /v1/access-reviews`: as últimas revisões, da mais nova para a mais antiga. */
export const accessReviewListSchema = z.strictObject({
  items: z.array(accessReviewSummarySchema).max(MAX_ACCESS_REVIEW_HISTORY),
});
export type AccessReviewList = z.infer<typeof accessReviewListSchema>;

/**
 * A situação da revisão: nunca concluída, em dia, vencendo (nos últimos `ACCESS_REVIEW_DUE_SOON_DAYS`) ou vencida.
 */
export const ACCESS_REVIEW_STATES = ['never', 'ok', 'due_soon', 'overdue'] as const;
export type AccessReviewState = (typeof ACCESS_REVIEW_STATES)[number];

export const ACCESS_REVIEW_STATE_LABELS: Readonly<Record<AccessReviewState, string>> = {
  never: 'Nunca revisado',
  ok: 'Em dia',
  due_soon: 'Vence em breve',
  overdue: 'Revisão vencida',
};

/**
 * `GET /v1/access-reviews/status`: a situação para a tela e para o relatório executivo mensal. Os números são os da
 * última revisão concluída; a em andamento vem à parte.
 */
export const accessReviewStatusSchema = z.strictObject({
  state: z.enum(ACCESS_REVIEW_STATES),
  lastCompletedAt: z.iso.datetime().nullable(),
  lastCompletedBy: personSchema.nullable(),
  /** A última concluída mais 90 dias; nulo se nunca houve. */
  dueAt: z.iso.datetime().nullable(),
  /** Identidades e marcadas para remover na última concluída. */
  identities: z.int().min(0),
  toRemove: z.int().min(0),
  inProgress: accessReviewSummarySchema.nullable(),
});
export type AccessReviewStatusView = z.infer<typeof accessReviewStatusSchema>;

/** A situação pela data da última concluída, no instante `now`. */
export function accessReviewState(lastCompletedAt: Date | null, now: Date): AccessReviewState {
  if (lastCompletedAt === null) return 'never';
  const due = accessReviewDueAt(lastCompletedAt).getTime();
  if (now.getTime() >= due) return 'overdue';
  if (due - now.getTime() <= ACCESS_REVIEW_DUE_SOON_DAYS * 24 * 60 * 60 * 1000) return 'due_soon';
  return 'ok';
}

export function accessReviewDueAt(lastCompletedAt: Date): Date {
  return new Date(lastCompletedAt.getTime() + ACCESS_REVIEW_INTERVAL_DAYS * 24 * 60 * 60 * 1000);
}

/**
 * A decisão de uma identidade. "Manter" pede justificativa curta (por que a pessoa ainda precisa do acesso); em
 * "remover", a nota é opcional. Enquanto a revisão está em andamento, a decisão pode ser trocada.
 */
export const accessReviewDecisionInputSchema = z
  .strictObject({
    decision: z.enum(ACCESS_DECISIONS),
    justification: z.string().trim().max(MAX_ACCESS_REVIEW_JUSTIFICATION).optional(),
  })
  .refine((input) => input.decision !== 'keep' || (input.justification ?? '').length >= 3, {
    error: 'informe a justificativa para manter',
    path: ['justification'],
  });
export type AccessReviewDecisionInput = z.infer<typeof accessReviewDecisionInputSchema>;
