import { z } from 'zod';
import { wazuhAgentRefSchema } from './agents.js';
import { cloudAccountRefSchema } from './cloud-accounts.js';
import { checkCustomRange, customRangeShape, type HistoryPeriod } from './history.js';
import { MITRE_TACTIC_NAMES, MITRE_TECHNIQUE_PATTERN } from './mitre.js';
import { withPagination } from './pagination.js';
import { authorSchema } from './protected-resources.js';

/**
 * Achados (T5.3 a T5.5): alertas do Wazuh já vinculados a um cliente e gravados no PostgreSQL, onde ficam os estados
 * humanos (status e comentários). A severidade vem das regras da T5.3; os status, da T5.5. O evento bruto continua
 * no indexer e só vem no detalhe.
 */

export const FINDING_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

/** Novo, em análise, legítimo (comportamento esperado; pode virar exceção) e resolvido. */
export const FINDING_STATUSES = ['new', 'investigating', 'legitimate', 'resolved'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

/**
 * Por que o alerta foi fechado. Legítimo: o que aconteceu era permitido. Resolvido: era ataque ou problema, e foi tratado.
 * - `false_positive`: a regra errou (o evento não é o que ela diz).
 * - `expected`: esperado ou autorizado (a ação aconteceu e era permitida).
 * - `duplicate`: o mesmo fato já está em outro alerta ou incidente.
 * - `true_positive`: verdadeiro positivo, tratado.
 * - `contained`: era ataque, e foi contido antes de causar dano (barrado, bloqueado, sem sucesso).
 */
export const CLOSE_REASONS = [
  'false_positive',
  'expected',
  'duplicate',
  'true_positive',
  'contained',
] as const;
export type CloseReason = (typeof CLOSE_REASONS)[number];
export const closeReasonSchema = z.enum(CLOSE_REASONS);

/**
 * Fontes de log: as da AWS (lidas pelo Wazuh: a trilha, o GuardDuty, o WAF, os flow logs da VPC e os grupos do
 * CloudWatch Logs), a auditoria da GCP (lida do Pub/Sub pelo próprio nó), do Cloudflare (lidos pela API dele, com o
 * token do cofre do nó) a auditoria da conta e os eventos de segurança das zonas (WAF, limite de taxa, DDoS), e os
 * agentes do Wazuh nas instâncias do cliente. Os achados da AWS lidos pela API de cada serviço (tarefa `aws-findings`
 * do worker, onboarding self-service): o Security Hub, o Inspector e o Access Analyzer; o GuardDuty lido pela API cai
 * na mesma fonte (`guardduty`) e na mesma chave do que chega pelo Wazuh. Os ataques web vistos nos logs de acesso dos
 * balanceadores (`alb`) são do motor próprio do nó, sem evento bruto: a evidência tem rota à parte
 * (`finding-evidence.ts`).
 *
 * A lista é fechada também nas respostas: um painel de antes recusa a resposta com uma fonte que ele não conhece. Um valor
 * novo entra aqui numa versão, e só é gravado num achado numa versão seguinte (`docs/ARQUITETURA.md`).
 */
export const FINDING_SOURCES = [
  'cloudtrail',
  'guardduty',
  'waf',
  'security_hub',
  'inspector',
  'access_analyzer',
  'vpc_flow',
  'alb',
  'cloudwatch_logs',
  'gcp_audit',
  'cloudflare_audit',
  'cloudflare_waf',
  'wazuh_agent',
] as const;
export type FindingSource = (typeof FINDING_SOURCES)[number];

/**
 * De onde veio o achado: a conta (AWS, projeto da GCP ou Cloudflare) ou, nos alertas das instâncias do cliente, o
 * agente do Wazuh (`agent:<id>`). Os formatos não se sobrepõem.
 */
export const findingOriginSchema = z.union([cloudAccountRefSchema, wazuhAgentRefSchema], {
  error: 'origem inválida',
});

/**
 * Períodos do filtro (os dias de cada um em `HISTORY_PERIOD_DAYS`). A API recusa o período mais longo que o histórico
 * do plano do nó (PR-20): `12m` só no plano com 365 dias ou mais.
 */
export const FINDING_PERIODS = ['24h', '7d', '30d', '90d', '12m'] as const satisfies readonly HistoryPeriod[];
export type FindingPeriod = (typeof FINDING_PERIODS)[number];

/** Busca de texto livre nos achados (tela Detecções): uma linha, sem caractere de controle. */
export const findingSearchSchema = z
  .string()
  .trim()
  .min(1)
  .max(200)
  .refine(
    (value) =>
      ![...value].some((char) => {
        const code = char.charCodeAt(0);
        return code < 32 || code === 127;
      }),
    { error: 'caractere de controle não é permitido' },
  );

/**
 * Filtros de achados, comuns à lista de achados e à tela Detecções: severidade, status, conta, período (ou intervalo
 * personalizado), fonte de log, tática e técnica do MITRE ATT&CK e a busca de texto (no título, no evento, no recurso,
 * no usuário, no IP, na chave de acesso e na conta, sem diferenciar maiúsculas). Todos opcionais: um painel de antes
 * manda só os quatro primeiros.
 */
export const findingFilterShape = {
  severity: z.enum(FINDING_SEVERITIES).optional(),
  status: z.enum(FINDING_STATUSES).optional(),
  accountId: cloudAccountRefSchema.optional(),
  period: z.enum(FINDING_PERIODS).optional(),
  ...customRangeShape,
  source: z.enum(FINDING_SOURCES).optional(),
  tactic: z.enum(MITRE_TACTIC_NAMES).optional(),
  technique: z
    .string()
    .regex(MITRE_TECHNIQUE_PATTERN, { error: 'técnica fora do padrão (T1078 ou T1078.004)' })
    .optional(),
  q: findingSearchSchema.optional(),
};

/** Ordem da lista de alertas (E-06): a mais recente primeiro (o padrão) ou a mais grave primeiro, e a mais recente nela. */
export const FINDING_SORTS = ['recent', 'severity'] as const;
export type FindingSort = (typeof FINDING_SORTS)[number];

/**
 * O tipo do alerta (E-06): a fila do caso em que ele entrou, as mesmas três dos casos (`CASE_QUEUES`). Detecção e postura
 * vêm do caso: o alerta que ainda não entrou em caso nenhum (casos desligados, ou à espera do agrupamento) não entra nelas.
 * A vulnerabilidade vem da regra do alerta, com caso ou sem, e só aparece com este filtro: sem `type`, a lista a deixa de
 * fora (risco mapeado, não ataque; decisão de 27/11/2026).
 */
export const FINDING_TYPES = ['detection', 'posture', 'vulnerability'] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

/**
 * A lista de alertas. Opcionais (o painel de antes não os manda, e um nó de antes os recusa, porque a query é estrita):
 * `sort` e `type` (E-06), e a exceção que os marcou (`exception`, o id de uma de usuário, IP ou recurso ou de uma ampla):
 * os alertas que ela marcou na chegada e os que estavam em aberto e ela resolveu ao ser criada.
 */
export const findingListQuerySchema = withPagination({
  ...findingFilterShape,
  sort: z.enum(FINDING_SORTS).optional(),
  type: z.enum(FINDING_TYPES).optional(),
  exception: z.uuid().optional(),
}).superRefine(checkCustomRange);
export type FindingListQuery = z.infer<typeof findingListQuerySchema>;

const nullableText = z.string().max(2048).nullable();

export const findingSchema = z.strictObject({
  id: z.uuid(),
  /** A conta de onde veio o evento ou, nos alertas das instâncias, o agente (`agent:<id>`). */
  accountId: findingOriginSchema,
  occurredAt: z.iso.datetime(),
  severity: z.enum(FINDING_SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  /** Descrição da regra do Wazuh. */
  title: z.string().max(500),
  source: z.enum(FINDING_SOURCES),
  eventName: nullableText,
  region: nullableText,
  resource: nullableText,
  actor: z.strictObject({
    user: nullableText,
    type: nullableText,
    accessKeyId: nullableText,
    ip: nullableText,
  }),
  mitreTactics: z.array(z.string().max(100)).max(20),
  /** Incidente em que o achado entrou (T5.6), se entrou. */
  incidentId: z.uuid().nullable(),
  commentCount: z.number().int().min(0),
});
export type Finding = z.infer<typeof findingSchema>;

export const findingCommentSchema = z.strictObject({
  id: z.uuid(),
  author: authorSchema,
  body: z.string(),
  createdAt: z.iso.datetime(),
});
export type FindingComment = z.infer<typeof findingCommentSchema>;

export const findingDetailSchema = findingSchema.extend({
  ruleId: z.string().regex(/^\d{1,6}$/),
  ruleLevel: z.number().int().min(0).max(16),
  mitreTechniques: z.array(z.string().max(20)).max(50),
  comments: z.array(findingCommentSchema).max(500),
  /** Evento bruto do indexer; null quando já saiu da retenção (90 dias). */
  rawEvent: z.record(z.string(), z.unknown()).nullable(),
});
export type FindingDetail = z.infer<typeof findingDetailSchema>;

/** Texto de comentário: aceita quebra de linha e tabulação, nenhum outro caractere de controle. */
const commentText = z
  .string()
  .trim()
  .min(1)
  .max(2000)
  .refine(
    (value) =>
      ![...value].some((char) => {
        const code = char.charCodeAt(0);
        return (code < 32 && char !== '\n' && char !== '\t') || code === 127;
      }),
    { error: 'caractere de controle não é permitido' },
  );

/**
 * Mudar o status (T5.5). Um comentário opcional explica a decisão e entra junto, na mesma auditoria. Fechar o alerta
 * (legítimo ou resolvido) pede o motivo (`closeReason`, `CLOSE_REASONS_BY_STATUS`); a API recusa sem ele (400,
 * `CLOSE_REASON_REQUIRED`). Opcional no schema: um nó de antes recusa o campo (o pedido é estrito), e quem decide se ele
 * falta é a API.
 */
export const findingStatusUpdateSchema = z.strictObject({
  status: z.enum(FINDING_STATUSES),
  comment: commentText.optional(),
  closeReason: closeReasonSchema.optional(),
});
export type FindingStatusUpdate = z.infer<typeof findingStatusUpdateSchema>;

export const findingCommentCreateSchema = z.strictObject({ body: commentText });
export type FindingCommentCreate = z.infer<typeof findingCommentCreateSchema>;

/**
 * Janela da sugestão de alertas relacionados (`GET /v1/findings/:id/related`), em minutos para cada lado do alerta: a
 * mesma da regra de correlação (usuário, chave de acesso, IP ou recurso em comum).
 */
export const RELATED_FINDINGS_WINDOW_MINUTES = 60;
/** Quantos relacionados a sugestão traz: com o próprio alerta, cabem num pedido de promover (50). */
export const MAX_RELATED_FINDINGS = 49;

/**
 * Alertas relacionados a um alerta: do mesmo cliente, ainda em validação (novo ou em análise), fora de incidente, com
 * usuário, chave, IP ou recurso em comum dentro da janela. É só sugestão: o painel pré-seleciona ao promover.
 */
export const relatedFindingsSchema = z.strictObject({
  items: z.array(findingSchema).max(MAX_RELATED_FINDINGS),
});
export type RelatedFindings = z.infer<typeof relatedFindingsSchema>;
