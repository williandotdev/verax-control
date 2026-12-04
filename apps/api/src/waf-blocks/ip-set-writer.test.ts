import {
  GetIPSetCommand,
  GetWebACLCommand,
  UpdateIPSetCommand,
  UpdateWebACLCommand,
  type WAFV2Client,
} from '@aws-sdk/client-wafv2';
import { describe, expect, it } from 'vitest';
import { applySetChange, MAX_LOCK_RETRIES, veraxSetsOnly, WafWriteViolation } from './ip-set-writer.js';

function lockError(): Error {
  const error = new Error('WAFOptimisticLockException');
  error.name = 'WAFOptimisticLockException';
  return error;
}

/** Uma lista só, com o `LockToken` que muda a cada escrita e outras escritas no meio, quando pedido. */
function fakeSet(initial: string[], interleaved: string[][] = []) {
  let addresses = [...initial];
  let token = 1;
  const pending = [...interleaved];
  const calls: string[] = [];
  const client = {
    send: (command: { constructor: { name: string }; input: Record<string, unknown> }) => {
      calls.push(command.constructor.name);
      if (command instanceof GetIPSetCommand) {
        return Promise.resolve({
          IPSet: { Addresses: [...addresses], Description: 'Verax' },
          LockToken: String(token),
        });
      }
      const other = pending.shift();
      if (other !== undefined) {
        addresses = [...new Set([...addresses, ...other])];
        token += 1;
        return Promise.reject(lockError());
      }
      if (command.input['LockToken'] !== String(token)) return Promise.reject(lockError());
      addresses = [...(command.input['Addresses'] as string[])];
      token += 1;
      return Promise.resolve({});
    },
  };
  return { client: client as never, calls, addresses: () => [...addresses].sort() };
}

const SET = {
  name: 'verax-bloqueio-v4',
  id: 'dddddddd-0000-4000-8000-000000000001',
  scope: 'REGIONAL' as const,
};

describe('escrita nas listas da Verax', () => {
  it('soma e tira só o pedido, e o que outra escrita pôs no meio fica (LockToken)', async () => {
    const set = fakeSet(['192.0.2.1/32'], [['192.0.2.9/32']]);
    const result = await applySetChange(
      set.client,
      SET,
      { add: ['198.51.100.5/32'], remove: ['192.0.2.1/32'] },
      { maxEntries: 10 },
    );
    expect(result).toMatchObject({ conflicts: 1, wrote: true, added: ['198.51.100.5/32'] });
    expect(set.addresses()).toEqual(['192.0.2.9/32', '198.51.100.5/32']);
  });

  it('sem mudança, não reescreve; o teto recusa crescer além dele', async () => {
    const set = fakeSet(['198.51.100.5/32']);
    expect(
      await applySetChange(set.client, SET, { add: ['198.51.100.5/32'], remove: [] }, { maxEntries: 10 }),
    ).toMatchObject({
      wrote: false,
    });
    expect(set.calls).toEqual(['GetIPSetCommand']);
    await expect(
      applySetChange(set.client, SET, { add: ['198.51.100.6/32'], remove: [] }, { maxEntries: 1 }),
    ).rejects.toThrow('teto');
  });

  it('desiste depois de tantos conflitos seguidos', async () => {
    const set = fakeSet(
      [],
      Array.from({ length: MAX_LOCK_RETRIES + 1 }, (_, i) => [`192.0.2.${i + 20}/32`]),
    );
    await expect(
      applySetChange(set.client, SET, { add: ['198.51.100.5/32'], remove: [] }, { maxEntries: 100 }),
    ).rejects.toMatchObject({ name: 'WAFOptimisticLockException' });
  });

  it('a trava recusa, antes da rede, outro comando ou outra lista', () => {
    const sent: string[] = [];
    const guarded = veraxSetsOnly<WAFV2Client>({
      send: (command: { constructor: { name: string } }) => {
        sent.push(command.constructor.name);
        return Promise.resolve({});
      },
    } as never);
    expect(() => guarded.send(new UpdateWebACLCommand({ Name: 'verax-bloqueio-v4' } as never))).toThrow(
      WafWriteViolation,
    );
    expect(() =>
      guarded.send(new GetWebACLCommand({ Name: 'Api-Prod-Acl', Id: 'x', Scope: 'REGIONAL' })),
    ).toThrow(WafWriteViolation);
    expect(() =>
      guarded.send(
        new UpdateIPSetCommand({
          Name: 'BloquerAuto',
          Id: 'x',
          Scope: 'REGIONAL',
          Addresses: [],
          LockToken: 't',
        }),
      ),
    ).toThrow(WafWriteViolation);
    expect(sent).toEqual([]);
    void guarded.send(new GetIPSetCommand({ Name: 'verax-desafio-v6', Id: 'x', Scope: 'REGIONAL' }));
    expect(sent).toEqual(['GetIPSetCommand']);
  });
});
