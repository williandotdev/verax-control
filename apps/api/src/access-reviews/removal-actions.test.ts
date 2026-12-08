import { remediationChangeSchema, remediationActionSchema } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import type { Prisma } from '../generated/prisma/client.js';
import {
  ACCESS_REMOVAL_DUE_DAYS,
  createRemovalActions,
  removalActionData,
  removalPriority,
  type RemovalItem,
} from './removal-actions.js';

const ACCOUNT = '111111111111';
/** 08/12/2026 às 01:30 em Brasília (04:30 UTC): "hoje" é 08/12, e o prazo, 07/01/2027. */
const NOW = new Date('2026-12-08T04:30:00.000Z');

const item = (overrides: Partial<RemovalItem> = {}): RemovalItem => ({
  id: '0193a6b0-0000-7000-8000-000000000001',
  kind: 'iam_user',
  accountId: ACCOUNT,
  identifier: `arn:aws:iam::${ACCOUNT}:user/ana`,
  label: 'ana',
  reasons: ['console_without_mfa'],
  justification: null,
  ...overrides,
});

describe('ação de correção da identidade marcada "remover"', () => {
  it('título, descrição, origem na revisão de acessos, prazo de 30 dias e o mês do prazo', () => {
    expect(ACCESS_REMOVAL_DUE_DAYS).toBe(30);
    expect(removalActionData(item(), NOW)).toEqual({
      title: 'Remover acesso: ana',
      description: `Usuário IAM arn:aws:iam::${ACCOUNT}:user/ana (conta ${ACCOUNT}), marcado para remover na revisão de acessos.`,
      priority: 'medium',
      originKind: 'access_review',
      originId: '0193a6b0-0000-7000-8000-000000000001',
      originLabel: 'Usuário IAM: ana',
      dueDate: '2027-01-07',
      targetMonth: '2027-01',
    });
  });

  it('o dia é o de Brasília: 23h do dia 7 ainda conta a partir do dia 7', () => {
    const lateNight = new Date('2026-12-08T02:00:00.000Z');
    expect(removalActionData(item(), lateNight).dueDate).toBe('2027-01-06');
  });

  it('a nota do administrador vai na descrição; sem conta (painel), sem o trecho da conta', () => {
    const data = removalActionData(
      item({
        kind: 'panel_admin',
        accountId: null,
        identifier: 'ex-admin@cliente.exemplo',
        label: 'Ex Admin',
        reasons: ['panel_admin', 'panel_without_mfa'],
        justification: 'Saiu da empresa.',
      }),
      NOW,
    );
    expect(data.description).toBe(
      'Administrador do painel ex-admin@cliente.exemplo, marcado para remover na revisão de acessos. Nota: Saiu da empresa.',
    );
    expect(data.originLabel).toBe('Administrador do painel: Ex Admin');
  });

  it('prioridade alta para a root e para quem recebeu administrador ou IAM total; média nas demais', () => {
    expect(removalPriority({ kind: 'aws_root', reasons: ['root_account'] })).toBe('high');
    expect(removalPriority({ kind: 'iam_role', reasons: ['admin_granted'] })).toBe('high');
    expect(removalPriority({ kind: 'iam_user', reasons: ['iam_full_granted', 'old_access_key'] })).toBe(
      'high',
    );
    expect(removalPriority({ kind: 'iam_user', reasons: ['unused_access_key'] })).toBe('medium');
    expect(removalPriority({ kind: 'cloudflare_member', reasons: ['cloudflare_admin_granted'] })).toBe(
      'medium',
    );
  });

  it('corta título, descrição e nome da origem nos limites do plano', () => {
    const long = 'x'.repeat(2000);
    const data = removalActionData(item({ label: long, identifier: long, justification: long }), NOW);
    expect(data.title).toHaveLength(120);
    expect(data.title.endsWith('…')).toBe(true);
    expect(data.description).toHaveLength(1000);
    expect(data.originLabel).toHaveLength(500);
  });

  it('grava a ação e o evento "created" de cada uma, na ordem, com o autor da conclusão', async () => {
    const created: { action: Record<string, unknown>; event: Record<string, unknown> }[] = [];
    let sequence = 0;
    const db = {
      remediationAction: {
        create: ({ data }: { data: Record<string, unknown> }) => {
          sequence += 1;
          const row = {
            id: `0193a6b0-0000-7000-8000-00000000010${sequence}`,
            title: data.title,
            description: data.description,
            priority: data.priority,
            originKind: data.originKind,
            originId: data.originId,
            originLabel: data.originLabel,
            assignee: null,
            assigneeId: null,
            dueDate: data.dueDate,
            targetMonth: data.targetMonth,
            status: 'todo',
            completedAt: null,
            createdBy: { id: 'admin-1', name: 'Bruna Admin' },
            createdAt: NOW,
            updatedAt: NOW,
          };
          created.push({ action: data, event: {} });
          return Promise.resolve(row);
        },
      },
      remediationEvent: {
        create: ({ data }: { data: Record<string, unknown> }) => {
          const last = created.at(-1);
          if (last) last.event = data;
          return Promise.resolve({});
        },
      },
    } as unknown as Prisma.TransactionClient;

    const actions = await createRemovalActions(
      db,
      { id: 'admin-1', name: 'Bruna Admin' },
      [
        item({
          id: '0193a6b0-0000-7000-8000-0000000000a1',
          kind: 'aws_root',
          label: `Root da conta ${ACCOUNT}`,
        }),
        item({ id: '0193a6b0-0000-7000-8000-0000000000a2' }),
      ],
      NOW,
    );

    expect(actions).toHaveLength(2);
    for (const action of actions) expect(remediationActionSchema.safeParse(action).success).toBe(true);
    expect(actions.map((action) => [action.title, action.priority, action.origin])).toEqual([
      [
        `Remover acesso: Root da conta ${ACCOUNT}`,
        'high',
        {
          kind: 'access_review',
          id: '0193a6b0-0000-7000-8000-0000000000a1',
          label: `Root da AWS: Root da conta ${ACCOUNT}`,
        },
      ],
      [
        'Remover acesso: ana',
        'medium',
        { kind: 'access_review', id: '0193a6b0-0000-7000-8000-0000000000a2', label: 'Usuário IAM: ana' },
      ],
    ]);
    expect(actions[0]).toMatchObject({
      dueDate: '2027-01-07',
      targetMonth: '2027-01',
      status: 'todo',
      overdue: false,
    });

    // O que vai para o banco: o autor da sessão (nunca do corpo), o prazo como coluna de data, sem o cliente (o escopo põe).
    expect(created[0]?.action).toMatchObject({
      createdById: 'admin-1',
      dueDate: new Date('2027-01-07T00:00:00.000Z'),
    });
    expect(created[0]?.action).not.toHaveProperty('tenantId');
    expect(created[1]?.event).toMatchObject({
      actionId: actions[1]?.id,
      actorId: 'admin-1',
      actorName: 'Bruna Admin',
      kind: 'created',
      note: null,
    });
    const changes = remediationChangeSchema.array().parse(created[1]?.event.changes);
    expect(changes).toContainEqual({ field: 'title', from: null, to: 'Remover acesso: ana' });
    expect(changes).toContainEqual({ field: 'status', from: null, to: 'todo' });
  });

  it('nada marcado para remover: nenhuma ação', async () => {
    const db = {} as Prisma.TransactionClient;
    await expect(createRemovalActions(db, { id: 'admin-1', name: 'Bruna' }, [], NOW)).resolves.toEqual([]);
  });
});
