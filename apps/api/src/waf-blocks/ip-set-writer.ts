import { GetIPSetCommand, UpdateIPSetCommand, type WAFV2Client } from '@aws-sdk/client-wafv2';
import { WAF_VERAX_SET_NAMES, type WafScope } from '@verax/shared';
import { awsErrorName } from '../aws/web-identity.js';
import { commandName } from '../aws/discovery/read-only.js';
import { normalizeWafCidr } from './waf-values.js';

/**
 * A escrita nas listas da Verax (`GetIPSet` e `UpdateIPSet` com o `LockToken`). É a única escrita da Verax no WAF do
 * cliente, e só nas quatro listas da pilha `verax-control-blocker`: o papel nega todo o resto, e esta trava (a segunda
 * linha, como a de só leitura da descoberta) recusa antes da rede qualquer comando que não seja esses dois, ou que
 * aponte para outra lista.
 *
 * Concorrência: o `UpdateIPSet` troca a lista inteira, e o `LockToken` da leitura garante que ninguém escreveu entre a
 * leitura e a escrita. Com `WAFOptimisticLockException` (outra escrita no meio), a lista é lida de novo e a mudança é
 * recalculada sobre o que está lá: o que a outra escrita pôs fica, e nada se perde.
 */

const VERAX_NAMES: ReadonlySet<string> = new Set(
  Object.values(WAF_VERAX_SET_NAMES).flatMap((byVersion) => Object.values(byVersion)),
);
const ALLOWED_COMMANDS: ReadonlySet<string> = new Set(['GetIPSetCommand', 'UpdateIPSetCommand']);

export class WafWriteViolation extends Error {
  constructor(readonly command: string) {
    super(`a escrita no WAF só vale nas listas da Verax: ${command} foi recusado`);
    this.name = 'WafWriteViolation';
  }
}

type Sender = Pick<WAFV2Client, 'send'>;

/** O cliente com a trava: só `GetIPSet` e `UpdateIPSet`, só numa lista com o nome de uma lista da Verax. */
export function veraxSetsOnly<T extends { send: unknown }>(client: Pick<T, 'send'>): Pick<T, 'send'> {
  const target = client as unknown as { send(command: unknown, ...rest: unknown[]): unknown };
  const send = (command: unknown, ...rest: unknown[]): unknown => {
    const name = commandName(command);
    const input = (command as { input?: { Name?: unknown } } | null)?.input;
    if (!ALLOWED_COMMANDS.has(name) || typeof input?.Name !== 'string' || !VERAX_NAMES.has(input.Name)) {
      throw new WafWriteViolation(name || 'comando desconhecido');
    }
    return target.send(command, ...rest);
  };
  return { send };
}

export interface VeraxSetRef {
  name: string;
  id: string;
  scope: WafScope;
}

export interface SetChange {
  add: readonly string[];
  remove: readonly string[];
}

export interface SetWriteResult {
  /** O que está na lista depois da escrita (normalizado). */
  addresses: string[];
  /** Quantas vezes o `LockToken` venceu (outra escrita no meio). */
  conflicts: number;
  /** Se houve escrita (sem mudança, a lista não é reescrita). */
  wrote: boolean;
  /** O que não estava na lista e entrou agora (a conferência conta o que voltou). */
  added: string[];
}

export const MAX_LOCK_RETRIES = 5;

/**
 * Aplica a mudança na lista: lê, soma `add`, tira `remove` (só o que está em `remove`; o resto da lista fica) e escreve
 * com o `LockToken`. Repete a leitura em `WAFOptimisticLockException`, até `MAX_LOCK_RETRIES` vezes.
 */
export async function applySetChange(
  client: Sender,
  set: VeraxSetRef,
  change: SetChange,
  { maxEntries, signal }: { maxEntries: number; signal?: AbortSignal },
): Promise<SetWriteResult> {
  let conflicts = 0;
  for (;;) {
    signal?.throwIfAborted();
    const current = await client.send(new GetIPSetCommand({ Name: set.name, Id: set.id, Scope: set.scope }), {
      abortSignal: signal,
    });
    const lock = current.LockToken;
    if (lock === undefined) throw new Error('GetIPSet sem LockToken');
    const before = new Set<string>();
    for (const value of current.IPSet?.Addresses ?? []) {
      const normalized = normalizeWafCidr(value);
      if (normalized !== null) before.add(normalized);
    }
    const after = new Set(before);
    for (const value of change.add) after.add(value);
    for (const value of change.remove) after.delete(value);
    if (after.size > maxEntries && after.size > before.size) {
      throw new Error('teto de entradas da lista da Verax');
    }
    const same = after.size === before.size && [...after].every((value) => before.has(value));
    const added = [...after].filter((value) => !before.has(value)).sort();
    if (same) return { addresses: [...after].sort(), conflicts, wrote: false, added };
    try {
      await client.send(
        new UpdateIPSetCommand({
          Name: set.name,
          Id: set.id,
          Scope: set.scope,
          Addresses: [...after].sort(),
          LockToken: lock,
          // O UpdateIPSet troca tudo: a descrição da pilha vai junto, como estava.
          ...(current.IPSet?.Description !== undefined && { Description: current.IPSet.Description }),
        }),
        { abortSignal: signal },
      );
      return { addresses: [...after].sort(), conflicts, wrote: true, added };
    } catch (error) {
      if (awsErrorName(error) !== 'WAFOptimisticLockException' || conflicts >= MAX_LOCK_RETRIES) throw error;
      conflicts += 1;
    }
  }
}
