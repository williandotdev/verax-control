import type { BlockerClientFactory } from '../../src/waf-blocks/waf-block-job.js';
import { awsError } from '../inventory/fake-aws.js';

/**
 * A conta do cliente vista pelo papel `verax-control-blocker`, fictícia: as quatro listas da Verax (com o `LockToken`
 * que muda a cada escrita e o conflito programado) e o `GetRole` com a etiqueta das listas. Toda chamada fica
 * registrada; nada sai para a rede.
 */

export const SET_IDS = {
  blockV4: 'dddddddd-0000-4000-8000-000000000001',
  blockV6: 'dddddddd-0000-4000-8000-000000000002',
  challengeV4: 'dddddddd-0000-4000-8000-000000000003',
  challengeV6: 'dddddddd-0000-4000-8000-000000000004',
} as const;

export const SETS_TAG = `us-east-1 REGIONAL ${SET_IDS.blockV4} ${SET_IDS.blockV6} ${SET_IDS.challengeV4} ${SET_IDS.challengeV6}`;

const NAMES: Record<string, string> = {
  [SET_IDS.blockV4]: 'verax-bloqueio-v4',
  [SET_IDS.blockV6]: 'verax-bloqueio-v6',
  [SET_IDS.challengeV4]: 'verax-desafio-v4',
  [SET_IDS.challengeV6]: 'verax-desafio-v6',
};

export function fakeBlocker({
  updateError,
  tag = SETS_TAG,
}: { updateError?: Error; tag?: string | null } = {}) {
  const calls: { command: string; input: Record<string, unknown> }[] = [];
  const sets = new Map<string, { addresses: string[]; token: number }>(
    Object.values(NAMES).map((name) => [name, { addresses: [], token: 1 }]),
  );
  const conflicts = new Map<string, string>();

  const send = (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
    const name = command.constructor.name;
    const input = command.input;
    calls.push({ command: name, input });
    if (name === 'GetRoleCommand') {
      return Promise.resolve({
        Role: { Tags: tag === null ? [] : [{ Key: 'verax-control:waf-sets', Value: tag }] },
      });
    }
    const setName = String(input['Name']);
    const set = sets.get(setName);
    if (set === undefined || NAMES[String(input['Id'])] !== setName) {
      return Promise.reject(awsError('WAFNonexistentItemException'));
    }
    if (name === 'GetIPSetCommand') {
      return Promise.resolve({
        IPSet: {
          Name: setName,
          Id: input['Id'],
          Addresses: [...set.addresses],
          Description: 'Verax Control',
        },
        LockToken: String(set.token),
      });
    }
    if (name === 'UpdateIPSetCommand') {
      if (updateError !== undefined) return Promise.reject(updateError);
      // Outra escrita entre a leitura e esta: o token muda e a lista ganha o valor dela.
      const other = conflicts.get(setName);
      if (other !== undefined) {
        conflicts.delete(setName);
        set.addresses = [...new Set([...set.addresses, other])].sort();
        set.token += 1;
        return Promise.reject(awsError('WAFOptimisticLockException'));
      }
      if (input['LockToken'] !== String(set.token))
        return Promise.reject(awsError('WAFOptimisticLockException'));
      set.addresses = [...(input['Addresses'] as string[])].sort();
      set.token += 1;
      return Promise.resolve({ NextLockToken: String(set.token) });
    }
    return Promise.reject(new Error(`comando inesperado: ${name}`));
  };

  const client = { send } as never;
  const factory: BlockerClientFactory = () => ({ iam: () => client, wafv2: () => client });
  return {
    factory,
    calls,
    addresses: (name: string) => [...(sets.get(name)?.addresses ?? [])],
    set: (name: string, addresses: string[]) => {
      const set = sets.get(name);
      if (set !== undefined) {
        set.addresses = [...addresses].sort();
        set.token += 1;
      }
    },
    /** A próxima escrita na lista encontra outra escrita no meio, que pôs `value`. */
    conflictOnce: (name: string, value: string) => conflicts.set(name, value),
  };
}
