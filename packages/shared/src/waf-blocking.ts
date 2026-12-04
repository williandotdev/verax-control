import { z } from 'zod';
import type { Role } from './permissions.js';
import { WAF_RULE_ACTIONS, WAF_SCOPES, type WafRuleAction, type WafScope } from './waf-blocks.js';

/**
 * Bloqueio de IP no WAF com aprovação (XDR em degraus, degraus 1 e 2). A Verax nunca altera as regras nem as listas do
 * cliente: ela escreve só nas listas dela (pilha opcional `verax-control-blocker`), e o que essas listas fazem é a regra
 * que o cliente cria na Web ACL dele, depois das liberações, começando por contar (Count).
 *
 * - **Degrau 1 (contar):** a regra do cliente usa a lista da Verax com a ação Count. Bloquear um IP só o conta.
 * - **Degrau 2 (bloquear com aprovação):** a mesma regra com Block. Cada IP entra por um botão no alerta, com a
 *   aprovação de quem pode (`canApproveWafBlock`), prazo e as travas (`WAF_BLOCK_GUARDS`).
 * - Os degraus automáticos (desafio e bloqueio sem pessoa) vêm depois, desligados por padrão.
 */

/** As listas da Verax: o nome é fixo por escopo e região (a pilha as cria; o nó as acha pela etiqueta do papel). */
export const WAF_VERAX_SET_NAMES = {
  block: { IPV4: 'verax-bloqueio-v4', IPV6: 'verax-bloqueio-v6' },
  challenge: { IPV4: 'verax-desafio-v4', IPV6: 'verax-desafio-v6' },
} as const;

export const AWS_BLOCKER_ROLE_PATH = '/verax/';
export const AWS_BLOCKER_ROLE_NAME = 'verax-control-blocker';
export const AWS_BLOCKER_STACK_NAME = 'verax-control-blocker';
export const AWS_BLOCKER_TEMPLATE_FILE = 'verax-control-blocker.yaml';
/** A etiqueta do papel com a região, o escopo e os IDs das quatro listas, separados por espaço. */
export const AWS_BLOCKER_SETS_TAG = 'verax-control:waf-sets';

export function awsBlockerRoleArn(accountId: string): string {
  return `arn:aws:iam::${accountId}:role${AWS_BLOCKER_ROLE_PATH}${AWS_BLOCKER_ROLE_NAME}`;
}

export interface WafBlockerSets {
  region: string;
  scope: WafScope;
  block: { IPV4: string; IPV6: string };
  challenge: { IPV4: string; IPV6: string };
}

const SET_ID = /^[0-9a-f-]{1,64}$/;
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;

/** A etiqueta `verax-control:waf-sets` lida do papel: `<região> <escopo> <bloqueio v4> <bloqueio v6> <desafio v4> <desafio v6>`. */
export function parseBlockerSetsTag(value: string | null | undefined): WafBlockerSets | null {
  if (typeof value !== 'string' || value.length > 256) return null;
  const parts = value.split(' ');
  if (parts.length !== 6) return null;
  const [region = '', scope = '', b4 = '', b6 = '', c4 = '', c6 = ''] = parts;
  if (!REGION.test(region) || !(WAF_SCOPES as readonly string[]).includes(scope)) return null;
  if (![b4, b6, c4, c6].every((id) => SET_ID.test(id))) return null;
  return {
    region,
    scope: scope as WafScope,
    block: { IPV4: b4, IPV6: b6 },
    challenge: { IPV4: c4, IPV6: c6 },
  };
}

/** O ARN de uma lista da Verax, a partir da etiqueta. */
export function wafVeraxSetArn(
  accountId: string,
  sets: WafBlockerSets,
  mode: WafBlockMode,
  version: 'IPV4' | 'IPV6',
): string {
  const scope = sets.scope === 'CLOUDFRONT' ? 'global' : 'regional';
  return `arn:aws:wafv2:${sets.region}:${accountId}:${scope}/ipset/${WAF_VERAX_SET_NAMES[mode][version]}/${sets[mode][version]}`;
}

/** Quem aprova um bloqueio: a equipe da Verax (com o cliente escolhido) e o administrador do cliente. */
export function canApproveWafBlock(role: Role): boolean {
  return role === 'admin_verax' || role === 'admin_cliente';
}

export const WAF_BLOCK_MODES = ['block', 'challenge'] as const;
export type WafBlockMode = (typeof WAF_BLOCK_MODES)[number];

/**
 * O ciclo de uma entrada da Verax:
 * - `pending`: aprovada, esperando o worker escrever na lista;
 * - `active`: na lista, até `expiresAt`;
 * - `removing`: vencida ou desfeita, esperando o worker tirar da lista;
 * - `removed`: fora da lista;
 * - `failed`: a escrita não deu certo depois das tentativas (nada ficou na lista).
 */
export const WAF_BLOCK_STATES = ['pending', 'active', 'removing', 'removed', 'failed'] as const;
export type WafBlockState = (typeof WAF_BLOCK_STATES)[number];
/** As que estão (ou vão estar) na lista: contam no teto e impedem outra entrada do mesmo IP. */
export const WAF_BLOCK_OPEN_STATES = ['pending', 'active'] as const satisfies readonly WafBlockState[];

export const WAF_BLOCK_REMOVAL_REASONS = ['expired', 'undo', 'undo_all', 'canary', 'breaker'] as const;
export type WafBlockRemovalReason = (typeof WAF_BLOCK_REMOVAL_REASONS)[number];

/**
 * O prazo escalonado: 15 min na primeira vez, 1 h na segunda e 24 h a partir da terceira (o reincidente), contando os
 * bloqueios do mesmo IP no cliente nos últimos 30 dias. Com o sinal de IP compartilhado, nunca mais que 15 min.
 */
export const WAF_BLOCK_DURATIONS_MINUTES = [15, 60, 24 * 60] as const;
export const WAF_BLOCK_REPEAT_WINDOW_DAYS = 30;
export const WAF_BLOCK_SHARED_MAX_MINUTES = 15;

export function wafBlockDurationMinutes(previousBlocks: number, shared: boolean): number {
  const index = Math.min(Math.max(previousBlocks, 0), WAF_BLOCK_DURATIONS_MINUTES.length - 1);
  const minutes = WAF_BLOCK_DURATIONS_MINUTES[index] ?? WAF_BLOCK_DURATIONS_MINUTES[0];
  return shared ? Math.min(minutes, WAF_BLOCK_SHARED_MAX_MINUTES) : minutes;
}

/** O teto padrão de entradas nas listas da Verax por conta (a AWS aceita até 10.000 por lista). */
export const WAF_BLOCK_DEFAULT_MAX_ENTRIES = 500;
export const WAF_BLOCK_MAX_ENTRIES_LIMIT = 5_000;

/**
 * As travas, na ordem em que a tela as mostra. Cada uma passa ou falha; com uma falha, não há bloqueio (o sinal de IP
 * compartilhado é a exceção: pede a confirmação explícita e prazo curto).
 */
export const WAF_BLOCK_GUARDS = [
  'node_enabled',
  'tenant_enabled',
  'blocker_ready',
  'rule_present',
  'single_ip_alert',
  'single_address',
  'public_address',
  'not_customer_allowed',
  'not_protected_list',
  'not_cdn',
  'not_never_list',
  'not_trusted_source',
  'capacity',
  'not_shared',
] as const;
export type WafBlockGuard = (typeof WAF_BLOCK_GUARDS)[number];

export const wafBlockGuardResultSchema = z.strictObject({
  guard: z.enum(WAF_BLOCK_GUARDS),
  ok: z.boolean(),
  /** O nome da lista, da faixa ou o número que explica a falha (nunca dado sensível). */
  detail: z.string().max(200).nullable(),
});
export type WafBlockGuardResult = z.infer<typeof wafBlockGuardResultSchema>;

/** O degrau de uma regra que usa a lista de bloqueio da Verax numa Web ACL. */
export const WAF_STEPS = ['count', 'challenge', 'block'] as const;
export type WafStep = (typeof WAF_STEPS)[number];

export function wafStepOf(action: WafRuleAction): WafStep | null {
  if (action === 'count') return 'count';
  if (action === 'block') return 'block';
  if (action === 'challenge' || action === 'captcha') return 'challenge';
  return null;
}

export const wafVeraxRuleSchema = z.strictObject({
  webAclName: z.string().regex(/^[\w-]{1,128}$/),
  region: z.string().min(1).max(32),
  scope: z.enum(WAF_SCOPES),
  ruleName: z.string().regex(/^[\w-]{1,128}$/),
  priority: z.number().int().min(0),
  action: z.enum(WAF_RULE_ACTIONS),
  /** A lista da Verax que a regra usa (bloqueio ou desafio). */
  mode: z.enum(WAF_BLOCK_MODES),
  step: z.enum(WAF_STEPS).nullable(),
  /** As liberações por lista de IPs que vêm depois desta: o IP liberado nelas seria barrado antes (posição errada). */
  allowRulesAfter: z.array(z.string().regex(/^[\w-]{1,128}$/)).max(50),
  /** As liberações amplas (por país...) que vêm antes desta: o tráfego liberado por elas não chega à regra da Verax. */
  broadAllowsBefore: z.array(z.string().regex(/^[\w-]{1,128}$/)).max(50),
});
export type WafVeraxRule = z.infer<typeof wafVeraxRuleSchema>;

/** `GET /v1/findings/:id/waf-block`: o que o botão mostra antes da confirmação. */
export const wafBlockPreviewSchema = z.strictObject({
  ip: z.string().max(64).nullable(),
  /** O botão aparece (o alerta tem um IP único e o recurso está ligado no nó). */
  available: z.boolean(),
  /** Quem está na sessão pode aprovar. */
  canApprove: z.boolean(),
  /** Todas as travas passaram (com o sinal de IP compartilhado, depois da confirmação). */
  allowed: z.boolean(),
  /** O IP já está numa lista de bloqueio do cliente: o botão não age. */
  alreadyBlockedBy: z.strictObject({ listName: z.string().max(128), since: z.iso.datetime() }).nullable(),
  /** O IP já está numa lista da Verax (pendente ou ativo). */
  veraxBlockId: z.uuid().nullable(),
  guards: z.array(wafBlockGuardResultSchema).max(WAF_BLOCK_GUARDS.length),
  /** O sinal de IP compartilhado (CGNAT, operadora móvel): exige confirmação explícita e prazo curto. */
  shared: z.strictObject({ suspected: z.boolean(), reasons: z.array(z.string().max(120)).max(5) }),
  durationMinutes: z.number().int().min(1),
  previousBlocks: z.number().int().min(0),
  rules: z.array(wafVeraxRuleSchema).max(20),
});
export type WafBlockPreview = z.infer<typeof wafBlockPreviewSchema>;

/** `POST /v1/findings/:id/waf-block`. */
export const wafBlockCreateSchema = z.strictObject({
  /** A confirmação explícita do bloqueio de um IP com sinal de compartilhado. */
  confirmShared: z.boolean().default(false),
});
export type WafBlockCreate = z.infer<typeof wafBlockCreateSchema>;

export const wafVeraxBlockSchema = z.strictObject({
  id: z.uuid(),
  ip: z.string().max(64),
  mode: z.enum(WAF_BLOCK_MODES),
  state: z.enum(WAF_BLOCK_STATES),
  accountId: z.string().regex(/^\d{12}$/),
  findingId: z.uuid().nullable(),
  ruleId: z.string().max(16).nullable(),
  approvedBy: z.string().max(120).nullable(),
  approvedAt: z.iso.datetime(),
  durationMinutes: z.number().int().min(1),
  expiresAt: z.iso.datetime(),
  appliedAt: z.iso.datetime().nullable(),
  removedAt: z.iso.datetime().nullable(),
  removalReason: z.enum(WAF_BLOCK_REMOVAL_REASONS).nullable(),
  lastError: z.string().max(64).nullable(),
  automatic: z.boolean(),
  sharedConfirmed: z.boolean(),
});
export type WafVeraxBlock = z.infer<typeof wafVeraxBlockSchema>;

export const wafVeraxBlocksQuerySchema = z.strictObject({
  state: z.enum(['open', 'closed']).default('open'),
});
export type WafVeraxBlocksQuery = z.infer<typeof wafVeraxBlocksQuerySchema>;

export const wafVeraxBlockListSchema = z.strictObject({
  items: z.array(wafVeraxBlockSchema).max(500),
});
export type WafVeraxBlockList = z.infer<typeof wafVeraxBlockListSchema>;

/** As contas e a pilha do bloqueio: pronta, sem a pilha (o papel não existe) ou com erro. */
export const WAF_BLOCKER_STATES = ['ready', 'missing', 'error', 'unsupported'] as const;
export type WafBlockerState = (typeof WAF_BLOCKER_STATES)[number];

/** `GET /v1/waf-blocks/settings`: os interruptores, a pilha de cada conta, o degrau e a regra para colar. */
export const wafBlockSettingsSchema = z.strictObject({
  /** O interruptor do nó (`WAF_BLOCKING` no node.conf). Desligado, nada é escrito. */
  nodeEnabled: z.boolean(),
  /** O interruptor do cliente. */
  tenantEnabled: z.boolean(),
  canChange: z.boolean(),
  maxEntries: z.number().int().min(1),
  accounts: z
    .array(
      z.strictObject({
        accountId: z.string().regex(/^\d{12}$/),
        blocker: z.enum(WAF_BLOCKER_STATES).nullable(),
        region: z.string().max(32).nullable(),
        scope: z.enum(WAF_SCOPES).nullable(),
        /** Os ARNs das listas de bloqueio (para a regra), quando a pilha está pronta. */
        blockSetArns: z.strictObject({ IPV4: z.string().max(2048), IPV6: z.string().max(2048) }).nullable(),
        rules: z.array(wafVeraxRuleSchema).max(20),
        /** A prioridade sugerida para a regra nova na Web ACL da região da pilha (logo depois das liberações por lista). */
        suggestedPriority: z.number().int().min(0).nullable(),
        checkedAt: z.iso.datetime().nullable(),
      }),
    )
    .max(100),
});
export type WafBlockSettings = z.infer<typeof wafBlockSettingsSchema>;

export const wafBlockSettingsUpdateSchema = z.strictObject({ enabled: z.boolean() });
export type WafBlockSettingsUpdate = z.infer<typeof wafBlockSettingsUpdateSchema>;

/** O nome da regra que o painel sugere. */
export const WAF_VERAX_RULE_NAME = 'Verax-Bloqueio';

/**
 * A regra para o cliente colar na Web ACL dele (o JSON do console, "Rule JSON editor"): um OU das duas listas de
 * bloqueio da Verax (IPv4 e IPv6), começando por contar. A prioridade vem depois de todas as regras Allow da Web ACL.
 */
export function wafVeraxRuleJson(
  arns: { IPV4: string; IPV6: string },
  priority: number,
  action: 'Count' | 'Block' = 'Count',
): string {
  return JSON.stringify(
    {
      Name: WAF_VERAX_RULE_NAME,
      Priority: priority,
      Statement: {
        OrStatement: {
          Statements: [
            { IPSetReferenceStatement: { ARN: arns.IPV4 } },
            { IPSetReferenceStatement: { ARN: arns.IPV6 } },
          ],
        },
      },
      Action: { [action]: {} },
      VisibilityConfig: {
        SampledRequestsEnabled: true,
        CloudWatchMetricsEnabled: true,
        MetricName: WAF_VERAX_RULE_NAME,
      },
    },
    null,
    2,
  );
}
