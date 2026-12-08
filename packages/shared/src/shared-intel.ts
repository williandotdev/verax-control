import { z } from 'zod';
import { DETECTION_UA_GROUPS, normalizeDetectionCidr, normalizeDetectionValue } from './detection-rules.js';

/**
 * Inteligência compartilhada (fase 1; aprovada pelo responsável em 04/12/2026): o indicador de um atacante **confirmado**
 * num incidente de um cliente passa a proteger os outros, sem dizer de onde veio.
 *
 * 1. O nó junta os indicadores dos alertas que uma pessoa encerrou como ataque confirmado num incidente (resolvido como
 *    verdadeiro positivo ou contido: o endereço de origem, na rede /32 do IPv4 ou /64 do IPv6, e as famílias de
 *    ferramenta de ataque vistas) e os manda pelo canal que já existe (`POST /v1/node-sync`, seção `sharedIntel` do
 *    pedido), sem o id do cliente, sem conta, usuário, rota, host ou horário: só o valor, as ferramentas e os dias (UTC)
 *    da primeira e da última vez. Só o nó gerenciado de cliente contribui, e só quando o plano de controle pede
 *    (`contribute`), o que ele faz depois da linha nova dos Termos e do DPA. O nó na VM do cliente e o da própria Verax
 *    só recebem a lista.
 * 2. O plano de controle junta os de todos os clientes (quantos clientes, a primeira e a última vez), tira as faixas que
 *    nunca acusam ninguém (`isSharedIntelExcluded`: privadas, CGNAT, reservadas, túneis compartilhados), os endereços da
 *    própria Verax e a lista de permissão dele, e publica uma lista **assinada** (Ed25519), igual para todos os nós.
 * 3. O nó confere a assinatura com a chave fixada no código (`SHARED_INTEL_PUBLIC_KEYS`), guarda a lista e a usa como uma
 *    lista de IOCs gerenciada pela Verax (o cliente não edita): no tráfego do balanceador e como origem dos alertas das
 *    outras fontes. Todo indicador eleva um degrau a severidade do alerta de origem; o alerta "Indicador visto em outro
 *    cliente da Verax" só sai do indicador confirmado em `SHARED_INTEL_ALERT_MIN_CUSTOMERS` outros clientes.
 * 4. Desligada no plano de controle (`enabled: false` na resposta), o nó apaga a lista guardada na hora.
 *
 * Nada aqui usa `node:crypto` (o pacote também vai para o navegador): a assinatura e a conferência ficam nos apps.
 */

/** Por quanto tempo um indicador vale depois do último dia em que um alerta confirmado o viu. */
export const SHARED_INTEL_VALIDITY_DAYS = 30;
/** Quantos indicadores um nó manda numa chamada (os mais recentes primeiro). */
export const SHARED_INTEL_MAX_REPORTED = 300;
/** Quantos indicadores a lista publicada leva (os vistos por mais clientes e os mais recentes primeiro). */
export const SHARED_INTEL_MAX_ENTRIES = 1000;
/** Famílias de ferramenta por indicador. */
export const SHARED_INTEL_MAX_TOOLS = 4;
/**
 * Quantos clientes (fora o próprio nó) precisam ter confirmado o indicador para ele gerar alerta (990604 e 990605). Com
 * menos, o indicador só eleva a severidade do alerta de origem (o sinal fraco `ip_seen_elsewhere`): o que um cliente só
 * mandou não cria detecção nos outros (um cliente mal-intencionado, ou um erro de triagem, não acusa ninguém sozinho).
 */
export const SHARED_INTEL_ALERT_MIN_CUSTOMERS = 2;
/** A lista vale até `notAfter`: o nó que não recebe uma mais nova nesse prazo deixa de usá-la. */
export const SHARED_INTEL_LIST_TTL_DAYS = 7;
/** O formato do conteúdo assinado. Outro formato é outra versão do contrato. */
export const SHARED_INTEL_FORMAT = 'verax-shared-intel-v1' as const;
/** O maior conteúdo assinado (base64url do JSON): cerca de 1000 indicadores de 130 bytes. */
export const SHARED_INTEL_MAX_PAYLOAD_LENGTH = 240_000;

/**
 * As chaves públicas Ed25519 (o `x`, 32 bytes em base64url) em que o nó confia para a lista: fixadas aqui, nunca
 * baixadas (como a da entrada única). Vazia até o responsável gerar o par (roteiro `docs/runbooks/inteligencia-compartilhada.md`):
 * sem chave fixada, o nó não aceita lista nenhuma, e o plano de controle não publica com uma chave que não está aqui.
 * A chave nova entra antes da antiga sair (as duas valem durante a troca).
 */
export const SHARED_INTEL_PUBLIC_KEYS: readonly string[] = [];

/** `ip`: o endereço (/32) ou a rede /64 do IPv6. `ja4`: a impressão do TLS (quando alguma fonte a tiver). */
export const SHARED_INTEL_KINDS = ['ip', 'ja4'] as const;
export type SharedIntelKind = (typeof SHARED_INTEL_KINDS)[number];

/** As famílias de ferramenta de ataque (as do grupo `tool` das regras por cliente): o que se sabe de como atacou. */
export const SHARED_INTEL_TOOLS = DETECTION_UA_GROUPS.tool;
export type SharedIntelTool = (typeof SHARED_INTEL_TOOLS)[number];

// --- Endereços -------------------------------------------------------------------------------------------------------

interface Net {
  version: 4 | 6;
  /** Octetos (IPv4) ou grupos de 16 bits (IPv6). */
  words: number[];
  bits: 8 | 16;
  prefix: number;
}

function expandIpv6(text: string): number[] | null {
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const [head = [], rest = []] = halves.map((half) => (half === '' ? [] : half.split(':')));
  const missing = 8 - head.length - rest.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...new Array<string>(missing).fill('0'), ...rest];
  return groups.every((group) => /^[0-9a-f]{1,4}$/.test(group))
    ? groups.map((group) => Number.parseInt(group, 16))
    : null;
}

/**
 * Uma faixa em números (`203.0.113.0/24`, `2001:db8::/32`; o endereço sozinho é o /32 ou o /128), de qualquer
 * tamanho: as reservadas vão até /4. Os bits de máquina são ignorados na comparação.
 */
function netOf(cidr: string): Net | null {
  const [address = '', prefixText, ...rest] = cidr.trim().toLowerCase().split('/');
  if (rest.length > 0 || (prefixText !== undefined && !/^(?:0|[1-9]\d{0,2})$/.test(prefixText))) return null;
  if (address.includes('.')) {
    const words = address.split('.');
    if (
      words.length !== 4 ||
      !words.every((word) => /^(?:0|[1-9]\d{0,2})$/.test(word) && Number(word) <= 255)
    )
      return null;
    const prefix = prefixText === undefined ? 32 : Number(prefixText);
    return prefix <= 32 ? { version: 4, words: words.map(Number), bits: 8, prefix } : null;
  }
  const words = address.length <= 39 ? expandIpv6(address) : null;
  const prefix = prefixText === undefined ? 128 : Number(prefixText);
  return words === null || prefix > 128 ? null : { version: 6, words, bits: 16, prefix };
}

/** `outer` contém `inner` (mesma versão, prefixo menor ou igual e os bits de rede iguais). */
function contains(outer: Net, inner: Net): boolean {
  if (outer.version !== inner.version || outer.prefix > inner.prefix) return false;
  for (let i = 0; i < outer.words.length; i += 1) {
    const kept = Math.min(outer.bits, Math.max(0, outer.prefix - i * outer.bits));
    if (kept === 0) return true;
    const shift = outer.bits - kept;
    if ((outer.words[i] ?? 0) >> shift !== (inner.words[i] ?? 0) >> shift) return false;
  }
  return true;
}

/** Uma faixa IPv4 ou IPv6 de qualquer tamanho (a configuração do plano de controle: endereços da Verax e permissões). */
export function isSharedIntelCidr(text: string): boolean {
  return netOf(text) !== null;
}

/** As duas faixas têm algum endereço em comum (uma contém a outra). */
export function sharedIntelCidrsOverlap(a: string, b: string): boolean {
  const left = netOf(a);
  const right = netOf(b);
  return left !== null && right !== null && (contains(left, right) || contains(right, left));
}

/**
 * As faixas que nunca acusam ninguém: privadas, CGNAT (RFC 6598), loopback, link-local, multicast, reservadas, de
 * teste de desempenho, e as de túneis e traduções compartilhadas por muitos (6to4, Teredo, NAT64), em que bloquear um
 * endereço atinge quem não tem nada com o ataque. As faixas de documentação (192.0.2.0/24, 198.51.100.0/24,
 * 203.0.113.0/24 e 2001:db8::/32) ficam de fora desta lista de propósito: nunca circulam na internet, então nunca
 * chegam de tráfego de verdade, e são as que os testes do repositório (público) usam.
 */
export const SHARED_INTEL_EXCLUDED_RANGES = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::/8',
  '64:ff9b::/32',
  '100::/64',
  '2001::/32',
  '2002::/16',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
] as const;

const EXCLUDED_NETS: readonly Net[] = SHARED_INTEL_EXCLUDED_RANGES.map((range) => {
  const net = netOf(range);
  if (net === null) throw new Error(`faixa excluída inválida: ${range}`);
  return net;
});

/** O indicador de endereço cai numa faixa que nunca acusa ninguém (`SHARED_INTEL_EXCLUDED_RANGES`). */
export function isSharedIntelExcluded(cidr: string): boolean {
  const net = netOf(cidr);
  return net === null || EXCLUDED_NETS.some((excluded) => contains(excluded, net));
}

/**
 * O indicador de um endereço: o IPv4 como /32 e o IPv6 pela rede /64 dele (quem ataca por IPv6 troca de endereço dentro
 * do /64; é a mesma chave do motor dos logs do ALB). Null para o que não é endereço.
 */
export function sharedIntelIpValue(ip: string): string | null {
  const text = ip.trim().toLowerCase();
  if (text.includes('/')) return null;
  const single = normalizeDetectionCidr(text);
  if (single === null) return null;
  if (single.endsWith('/32') && single.includes('.')) return single;
  const net = netOf(single);
  if (net === null || net.version !== 6) return null;
  const head = net.words
    .slice(0, 4)
    .map((word) => word.toString(16))
    .join(':');
  return normalizeDetectionCidr(`${head}::/64`);
}

/** O valor está na forma que o contrato aceita: o IPv4 /32 ou a rede /64 do IPv6; a impressão JA4 em minúsculas. */
export function isSharedIntelValue(kind: SharedIntelKind, value: string): boolean {
  if (kind === 'ja4') return normalizeDetectionValue('ja4', value) === value;
  const normalized = normalizeDetectionCidr(value);
  if (normalized !== value) return false;
  return value.includes('.') ? value.endsWith('/32') : value.endsWith('/64');
}

// --- O que o nó manda --------------------------------------------------------------------------------------------------

/** Um dia em UTC (`AAAA-MM-DD`): os indicadores não levam o horário, que ajudaria a ligar o indicador ao cliente. */
const daySchema = z.iso.date({ error: 'dia inválido: use AAAA-MM-DD' });

const toolsSchema = z
  .array(z.enum(SHARED_INTEL_TOOLS))
  .max(SHARED_INTEL_MAX_TOOLS)
  .refine((tools) => new Set(tools).size === tools.length, { error: 'ferramenta repetida' });

const valueRefinement = {
  check: (item: { kind: SharedIntelKind; value: string }) => isSharedIntelValue(item.kind, item.value),
  error: 'valor fora do formato do tipo (IPv4 /32, IPv6 /64 ou JA4)',
};

/** Um indicador que o nó viu num alerta confirmado. Nada do cliente: o valor, as ferramentas e os dias. */
export const sharedIntelReportedSchema = z
  .strictObject({
    kind: z.enum(SHARED_INTEL_KINDS),
    value: z.string().min(1).max(64),
    tools: toolsSchema,
    firstSeen: daySchema,
    lastSeen: daySchema,
  })
  .refine(valueRefinement.check, { error: valueRefinement.error })
  .refine((item) => item.firstSeen <= item.lastSeen, { error: 'primeira vez depois da última' });
export type SharedIntelReported = z.infer<typeof sharedIntelReportedSchema>;

const ulidSchema = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/, { error: 'versão inválida' });

/** A seção `sharedIntel` do pedido do nó (só com a capacidade `shared_intel`). */
export const nodeSyncSharedIntelRequestSchema = z.strictObject({
  /** A versão da lista que o nó tem guardada (null: nenhuma): o plano de controle só manda uma mais nova. */
  listVersion: ulidSchema.nullable(),
  /** Os indicadores confirmados do cliente; vazia enquanto o plano de controle não pede (`contribute`). */
  indicators: z
    .array(sharedIntelReportedSchema)
    .max(SHARED_INTEL_MAX_REPORTED)
    .refine((items) => new Set(items.map((item) => `${item.kind}|${item.value}`)).size === items.length, {
      error: 'indicador repetido',
    }),
});
export type NodeSyncSharedIntelRequest = z.infer<typeof nodeSyncSharedIntelRequestSchema>;

// --- A lista publicada -------------------------------------------------------------------------------------------------

/** Um indicador da lista: quantos clientes o confirmaram, e quando, sem dizer quais. */
export const sharedIntelEntrySchema = z
  .strictObject({
    kind: z.enum(SHARED_INTEL_KINDS),
    value: z.string().min(1).max(64),
    tools: toolsSchema,
    /** Quantos clientes da Verax confirmaram o indicador num incidente. */
    customers: z.int().min(1).max(100_000),
    firstSeen: daySchema,
    lastSeen: daySchema,
    /** O último dia em que vale (`lastSeen` mais `SHARED_INTEL_VALIDITY_DAYS`). */
    expiresOn: daySchema,
  })
  .refine(valueRefinement.check, { error: valueRefinement.error });
export type SharedIntelEntry = z.infer<typeof sharedIntelEntrySchema>;

/** O conteúdo assinado (o JSON dentro de `payload`). */
export const sharedIntelListSchema = z.strictObject({
  format: z.literal(SHARED_INTEL_FORMAT),
  /** Cresce a cada publicação (ULID): o nó nunca troca a lista por uma mais velha. */
  version: ulidSchema,
  issuedAt: z.iso.datetime(),
  notAfter: z.iso.datetime(),
  entries: z
    .array(sharedIntelEntrySchema)
    .max(SHARED_INTEL_MAX_ENTRIES)
    .refine((items) => new Set(items.map((item) => `${item.kind}|${item.value}`)).size === items.length, {
      error: 'indicador repetido',
    }),
});
export type SharedIntelList = z.infer<typeof sharedIntelListSchema>;

/**
 * A lista como viaja: o JSON em base64url (`payload`) e a assinatura Ed25519 dos bytes desse texto (`signature`, 64
 * bytes em base64url), com a impressão digital RFC 7638 da chave (`keyId`, a mesma conta da entrada única). Assinar o
 * texto, e não o objeto, dispensa qualquer forma canônica de JSON.
 */
export const sharedIntelSignedListSchema = z.strictObject({
  keyId: z.string().regex(/^[A-Za-z0-9_-]{43}$/, { error: 'chave inválida' }),
  payload: z
    .string()
    .min(1)
    .max(SHARED_INTEL_MAX_PAYLOAD_LENGTH)
    .regex(/^[A-Za-z0-9_-]+$/, { error: 'conteúdo inválido' }),
  signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/, { error: 'assinatura inválida' }),
});
export type SharedIntelSignedList = z.infer<typeof sharedIntelSignedListSchema>;

/** A seção `sharedIntel` da resposta (só para quem anunciou a capacidade). */
export const nodeSyncSharedIntelResponseSchema = z
  .strictObject({
    /**
     * A inteligência compartilhada está ligada na Verax (a linha nova dos Termos e do DPA já publicada). `false`: o nó
     * apaga a lista guardada e o que tinha mandado, sem esperar o `notAfter` (desligar retira a proteção na hora).
     */
    enabled: z.boolean(),
    /**
     * O plano de controle quer os indicadores deste nó: ligada, e só o nó gerenciado de cliente (a identidade da GCP).
     * O nó na VM do cliente, que o próprio cliente controla, só recebe a lista.
     */
    contribute: z.boolean(),
    /** A lista mais nova, só quando o nó não a tem; null: nada novo (o nó segue com a que tem, até `notAfter`). */
    list: sharedIntelSignedListSchema.nullable(),
  })
  .refine((section) => section.enabled || (!section.contribute && section.list === null), {
    error: 'desligada, nem pedido de contribuir nem lista',
  });
export type NodeSyncSharedIntelResponse = z.infer<typeof nodeSyncSharedIntelResponseSchema>;

// --- O painel ----------------------------------------------------------------------------------------------------------

/**
 * `GET /v1/shared-intel`: a proteção compartilhada no nó, para o painel (sem nenhum indicador):
 * - `on`: há uma lista válida, em uso nas regras de IOC;
 * - `waiting`: a Verax ligou a proteção compartilhada (a última resposta do plano de controle disse `enabled`), mas o nó
 *   ainda não tem lista válida;
 * - `off`: o nó não sincroniza com a Verax, ou a Verax não ligou a proteção compartilhada (o painel não mostra o quadro).
 */
export const SHARED_INTEL_STATES = ['on', 'waiting', 'off'] as const;
export type SharedIntelState = (typeof SHARED_INTEL_STATES)[number];

export const sharedIntelStatusSchema = z.strictObject({
  state: z.enum(SHARED_INTEL_STATES),
  /**
   * Indicadores em vigor na lista para o cliente (os vencidos, os que o próprio nó mandou sozinho e os das isenções dele
   * ficam de fora), os que só elevam a severidade e os que também geram alerta.
   */
  indicators: z.int().min(0).max(SHARED_INTEL_MAX_ENTRIES),
  /** Quando a lista em uso foi publicada; null sem lista. */
  updatedAt: z.iso.datetime().nullable(),
  /** Este nó manda os indicadores dos incidentes confirmados dele. */
  contributing: z.boolean(),
});
export type SharedIntelStatus = z.infer<typeof sharedIntelStatusSchema>;
