import { createHash, createPublicKey, type KeyObject, sign } from 'node:crypto';
import {
  isSharedIntelExcluded,
  SHARED_INTEL_FORMAT,
  SHARED_INTEL_LIST_TTL_DAYS,
  SHARED_INTEL_MAX_ENTRIES,
  SHARED_INTEL_MAX_TOOLS,
  SHARED_INTEL_VALIDITY_DAYS,
  type SharedIntelEntry,
  type SharedIntelList,
  sharedIntelCidrsOverlap,
  sharedIntelListSchema,
  type SharedIntelReported,
  type SharedIntelSignedList,
  sharedIntelSignedListSchema,
  type SharedIntelTool,
  ssoThumbprintInput,
} from '@verax/shared';

/**
 * A inteligência compartilhada no plano de controle, a parte sem estado: juntar o que os nós mandaram, tirar o que nunca
 * deve acusar ninguém e assinar a lista. O `SharedIntelPublisher` lê e grava; aqui, só as contas.
 */

const DAY_MS = 24 * 60 * 60 * 1000;

const dayOf = (at: Date): string => at.toISOString().slice(0, 10);
const addDays = (day: string, days: number): string =>
  dayOf(new Date(Date.parse(`${day}T00:00:00.000Z`) + days * DAY_MS));

/** O que se sabe de cada nó na hora de juntar: os indicadores dele e os IPs de saída (que são da Verax). */
export interface SharedIntelContribution {
  indicators: readonly SharedIntelReported[];
}

export interface AggregateOptions {
  now: Date;
  /** Os endereços da própria Verax (os IPs de saída dos nós e os da configuração) e a lista de permissão. */
  excluded: readonly string[];
}

/** O que ficou de fora, por motivo (vai para o log: só contagens). */
export interface AggregateCounts {
  expired: number;
  future: number;
  reserved: number;
  verax: number;
  overflow: number;
}

/**
 * Junta os indicadores de todos os nós: um por tipo e valor, com quantos clientes o confirmaram (cada nó conta uma vez:
 * um nó é um cliente), o primeiro e o último dia, e as ferramentas mais citadas. Ficam de fora:
 * - o vencido (o último dia mais `SHARED_INTEL_VALIDITY_DAYS` antes de hoje) e o do futuro (o relógio do nó errado, ou
 *   alguém tentando esticar a validade);
 * - o endereço numa faixa que nunca acusa ninguém (`isSharedIntelExcluded`: privadas, CGNAT, reservadas, túneis
 *   compartilhados);
 * - o endereço da Verax ou da lista de permissão (`excluded`).
 *
 * A lista leva no máximo `SHARED_INTEL_MAX_ENTRIES`: os confirmados por mais clientes, depois os mais recentes.
 */
export function aggregateSharedIntel(
  contributions: readonly SharedIntelContribution[],
  options: AggregateOptions,
): { entries: SharedIntelEntry[]; counts: AggregateCounts } {
  const today = dayOf(options.now);
  const oldest = addDays(today, -SHARED_INTEL_VALIDITY_DAYS);
  const tomorrow = addDays(today, 1);
  const counts: AggregateCounts = { expired: 0, future: 0, reserved: 0, verax: 0, overflow: 0 };
  const merged = new Map<
    string,
    {
      entry: Omit<SharedIntelEntry, 'tools' | 'expiresOn'>;
      tools: Map<SharedIntelTool, number>;
    }
  >();
  const verdicts = new Map<string, keyof AggregateCounts | null>();
  for (const contribution of contributions) {
    const seen = new Set<string>();
    for (const item of contribution.indicators) {
      const key = `${item.kind}|${item.value}`;
      // Um nó repetindo o mesmo indicador conta uma vez.
      if (seen.has(key)) continue;
      seen.add(key);
      if (item.lastSeen < oldest) {
        counts.expired += 1;
        continue;
      }
      if (item.lastSeen > tomorrow) {
        counts.future += 1;
        continue;
      }
      let verdict = verdicts.get(key);
      if (verdict === undefined) {
        verdict =
          item.kind !== 'ip'
            ? null
            : isSharedIntelExcluded(item.value)
              ? 'reserved'
              : options.excluded.some((range) => sharedIntelCidrsOverlap(range, item.value))
                ? 'verax'
                : null;
        verdicts.set(key, verdict);
      }
      if (verdict !== null) {
        counts[verdict] += 1;
        continue;
      }
      const held = merged.get(key);
      if (held === undefined) {
        merged.set(key, {
          entry: {
            kind: item.kind,
            value: item.value,
            customers: 1,
            firstSeen: item.firstSeen,
            lastSeen: item.lastSeen,
          },
          tools: new Map(item.tools.map((tool) => [tool, 1])),
        });
        continue;
      }
      held.entry.customers += 1;
      if (item.firstSeen < held.entry.firstSeen) held.entry.firstSeen = item.firstSeen;
      if (item.lastSeen > held.entry.lastSeen) held.entry.lastSeen = item.lastSeen;
      for (const tool of item.tools) held.tools.set(tool, (held.tools.get(tool) ?? 0) + 1);
    }
  }
  const entries: SharedIntelEntry[] = [...merged.values()].map(({ entry, tools }) => ({
    ...entry,
    // As ferramentas citadas por mais clientes primeiro.
    tools: [...tools.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, SHARED_INTEL_MAX_TOOLS)
      .map(([tool]) => tool),
    expiresOn: addDays(entry.lastSeen, SHARED_INTEL_VALIDITY_DAYS),
  }));
  entries.sort(
    (a, b) =>
      b.customers - a.customers ||
      b.lastSeen.localeCompare(a.lastSeen) ||
      a.kind.localeCompare(b.kind) ||
      a.value.localeCompare(b.value),
  );
  counts.overflow = Math.max(0, entries.length - SHARED_INTEL_MAX_ENTRIES);
  return { entries: entries.slice(0, SHARED_INTEL_MAX_ENTRIES), counts };
}

/** O `x` da chave pública Ed25519 (32 bytes em base64url), a forma em que o nó a fixa. */
export function sharedIntelPublicX(key: KeyObject): string {
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  const jwk = publicKey.export({ format: 'jwk' });
  if (typeof jwk.x !== 'string') throw new TypeError('chave sem o x');
  return jwk.x;
}

/** A impressão digital RFC 7638 da chave (a mesma conta da entrada única): o `keyId` da lista. */
export function sharedIntelKeyId(x: string): string {
  return createHash('sha256').update(ssoThumbprintInput(x), 'utf8').digest('base64url');
}

/** A lista que vai ser assinada, com a validade a partir de `now`. */
export function sharedIntelListOf(version: string, entries: SharedIntelEntry[], now: Date): SharedIntelList {
  return sharedIntelListSchema.parse({
    format: SHARED_INTEL_FORMAT,
    version,
    issuedAt: now.toISOString(),
    notAfter: new Date(now.getTime() + SHARED_INTEL_LIST_TTL_DAYS * DAY_MS).toISOString(),
    entries,
  });
}

/**
 * Assina a lista: o JSON em base64url é o texto assinado (Ed25519 é determinística: sem nonce a errar). O que sai é
 * conferido pelo contrato antes de ir para o banco.
 */
export function signSharedIntelList(privateKey: KeyObject, list: SharedIntelList): SharedIntelSignedList {
  const payload = Buffer.from(JSON.stringify(list), 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(payload, 'ascii'), privateKey).toString('base64url');
  return sharedIntelSignedListSchema.parse({
    keyId: sharedIntelKeyId(sharedIntelPublicX(privateKey)),
    payload,
    signature,
  });
}
