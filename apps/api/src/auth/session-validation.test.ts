import { describe, expect, it, vi } from 'vitest';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { resolveSession, type SessionData } from './session-validation.js';

const TENANT_A = '00000000-0000-4000-8000-00000000000a';
const TENANT_B = '00000000-0000-4000-8000-00000000000b';

/**
 * Só o que `resolveSession` usa do Prisma: os clientes (ativos ou não), a marca do console da sessão (`consoleMfa`, que
 * o Better Auth não devolve) e a remoção da sessão.
 */
function fakePrisma(active: readonly string[], consoleMfa = false) {
  const findMany = vi.fn(({ take }: { take: number }) =>
    Promise.resolve(active.slice(0, take).map((id) => ({ id }))),
  );
  const findUnique = vi.fn(({ where }: { where: { id: string } }) =>
    Promise.resolve({ status: active.includes(where.id) ? 'active' : 'inactive' }),
  );
  const sessionFind = vi.fn(() => Promise.resolve({ consoleMfa }));
  const deleteMany = vi.fn(() => Promise.resolve({ count: 1 }));
  const prisma = {
    tenant: { findMany, findUnique },
    session: { deleteMany, findUnique: sessionFind },
  } as unknown as PrismaService;
  return { prisma, findMany, deleteMany, sessionFind };
}

function sessionOf(
  user: Partial<SessionData['user']> = {},
  activeTenantId: string | null = null,
): SessionData {
  const now = Date.now();
  return {
    session: {
      id: 'sessao-1',
      createdAt: new Date(now - 60_000),
      expiresAt: new Date(now + 10 * 60_000),
      activeTenantId,
    },
    user: {
      id: 'pessoa-1',
      email: 'equipe@verax.example',
      role: 'admin_verax',
      tenantId: null,
      status: 'active',
      twoFactorEnabled: true,
      mustChangePassword: false,
      ...user,
    },
  };
}

describe('resolveSession: a equipe vendo o painel como o cliente (STAFF_CUSTOMER_VIEW)', () => {
  it('com o interruptor e um cliente ativo só: o admin_cliente desse cliente, com o id de verdade da pessoa', async () => {
    const { prisma, findMany } = fakePrisma([TENANT_A]);
    const auth = await resolveSession(prisma, sessionOf({}, TENANT_A), { staffCustomerView: true });
    expect(auth).toEqual({
      sessionId: 'sessao-1',
      userId: 'pessoa-1',
      email: 'equipe@verax.example',
      role: 'admin_cliente',
      tenantId: TENANT_A,
      activeTenantId: null,
      scopeTenantId: TENANT_A,
      mfaEnabled: true,
      mustChangePassword: false,
      staffAsCustomer: true,
    });
    // A consulta é barata: dois clientes bastam para saber que não há um só.
    expect(findMany).toHaveBeenCalledWith(expect.objectContaining({ where: { status: 'active' }, take: 2 }));
  });

  it('com dois clientes ativos (ou nenhum): nada muda, a equipe nunca cai num cliente qualquer', async () => {
    for (const active of [[TENANT_A, TENANT_B], []]) {
      const { prisma } = fakePrisma(active);
      const auth = await resolveSession(prisma, sessionOf(), { staffCustomerView: true });
      expect(auth).toMatchObject({
        role: 'admin_verax',
        tenantId: null,
        scopeTenantId: null,
        activeTenantId: null,
      });
      expect(auth).not.toHaveProperty('staffAsCustomer');
    }
  });

  it('sem o interruptor: o admin_verax de sempre (com o cliente selecionado), sem consultar a lista', async () => {
    const { prisma, findMany } = fakePrisma([TENANT_A]);
    for (const options of [undefined, {}, { staffCustomerView: false }]) {
      const auth = await resolveSession(prisma, sessionOf({}, TENANT_A), options);
      expect(auth).toMatchObject({ role: 'admin_verax', tenantId: null, activeTenantId: TENANT_A });
      expect(auth?.scopeTenantId).toBe(TENANT_A);
      expect(auth).not.toHaveProperty('staffAsCustomer');
    }
    expect(findMany).not.toHaveBeenCalled();
  });

  it('as pessoas do cliente não mudam com o interruptor', async () => {
    const { prisma, findMany } = fakePrisma([TENANT_A]);
    for (const role of ['admin_cliente', 'analista_cliente', 'leitura']) {
      const auth = await resolveSession(prisma, sessionOf({ role, tenantId: TENANT_A }), {
        staffCustomerView: true,
      });
      expect(auth).toMatchObject({ role, tenantId: TENANT_A, scopeTenantId: TENANT_A, activeTenantId: null });
      expect(auth).not.toHaveProperty('staffAsCustomer');
    }
    expect(findMany).not.toHaveBeenCalled();
  });

  it('as regras da sessão valem antes: a sessão vencida continua apagada, sem visão de cliente', async () => {
    const { prisma, deleteMany } = fakePrisma([TENANT_A]);
    const expired = sessionOf();
    expired.session.createdAt = new Date(Date.now() - 13 * 60 * 60 * 1000);
    expect(await resolveSession(prisma, expired, { staffCustomerView: true })).toBeUndefined();
    expect(deleteMany).toHaveBeenCalledWith({ where: { id: 'sessao-1' } });
  });
});

describe('resolveSession: a sessão do console no nó de um cliente (consoleMfa)', () => {
  /** A conta de suporte como o primeiro acesso antigo a deixava: senha temporária e nenhum MFA do painel. */
  const freshSupport = {
    twoFactorEnabled: false,
    mustChangePassword: true,
    temporaryPasswordExpiresAt: new Date(Date.now() + 60 * 60 * 1000),
  };
  /** O nó de um cliente com a entrada única: a conta da Verax entra só pelo console. */
  const consoleNode = { consoleOnlyStaff: true };

  it('o MFA e a senha são os do console: MFA cumprido e nenhuma troca de senha pendente', async () => {
    const { prisma, deleteMany, sessionFind } = fakePrisma([TENANT_A], true);
    const auth = await resolveSession(prisma, sessionOf(freshSupport), consoleNode);
    expect(auth).toEqual({
      sessionId: 'sessao-1',
      userId: 'pessoa-1',
      email: 'equipe@verax.example',
      role: 'admin_verax',
      tenantId: null,
      activeTenantId: null,
      scopeTenantId: null,
      mfaEnabled: true,
      mustChangePassword: false,
      consoleMfa: true,
    });
    // A marca vem do banco (o Better Auth não a devolve).
    expect(sessionFind).toHaveBeenCalledWith({ where: { id: 'sessao-1' }, select: { consoleMfa: true } });
    expect(deleteMany).not.toHaveBeenCalled();
  });

  it('a senha temporária vencida (ou a marca sem prazo) não derruba a sessão do console', async () => {
    const { prisma } = fakePrisma([], true);
    for (const temporaryPasswordExpiresAt of [new Date(Date.now() - 60_000), null]) {
      const auth = await resolveSession(
        prisma,
        sessionOf({ ...freshSupport, temporaryPasswordExpiresAt }),
        consoleNode,
      );
      expect(auth).toMatchObject({ mfaEnabled: true, mustChangePassword: false, consoleMfa: true });
    }
  });

  it('a conta do piloto (MFA marcado sem segredo, sem troca pendente) entra igual, sem ajuste', async () => {
    const { prisma } = fakePrisma([], true);
    const auth = await resolveSession(
      prisma,
      sessionOf({ twoFactorEnabled: true, mustChangePassword: false }),
      consoleNode,
    );
    expect(auth).toMatchObject({ mfaEnabled: true, mustChangePassword: false, consoleMfa: true });
  });

  it('o nó deixou de ser "só pelo console" (as linhas SSO_* tiradas): a sessão marcada é apagada', async () => {
    const { prisma, deleteMany } = fakePrisma([], true);
    for (const options of [undefined, {}, { consoleOnlyStaff: false }]) {
      expect(await resolveSession(prisma, sessionOf(freshSupport), options)).toBeUndefined();
    }
    expect(deleteMany).toHaveBeenCalledTimes(3);
    expect(deleteMany).toHaveBeenCalledWith({ where: { id: 'sessao-1' } });
  });

  it('no nó "só pelo console", a sessão de senha da conta da Verax é apagada (a de antes da entrada única voltar)', async () => {
    const { prisma, deleteMany } = fakePrisma([], false);
    for (const user of [freshSupport, { twoFactorEnabled: true, mustChangePassword: false }]) {
      expect(await resolveSession(prisma, sessionOf(user), consoleNode)).toBeUndefined();
    }
    expect(deleteMany).toHaveBeenCalledTimes(2);
  });

  it('as pessoas do cliente não são afetadas pelo nó nem consultam a marca', async () => {
    const { prisma, deleteMany, sessionFind } = fakePrisma([TENANT_A], true);
    for (const role of ['admin_cliente', 'analista_cliente', 'leitura']) {
      const auth = await resolveSession(prisma, sessionOf({ role, tenantId: TENANT_A }), consoleNode);
      expect(auth).toMatchObject({ role, tenantId: TENANT_A, mfaEnabled: true, mustChangePassword: false });
      expect(auth).not.toHaveProperty('consoleMfa');
    }
    expect(sessionFind).not.toHaveBeenCalled();
    expect(deleteMany).not.toHaveBeenCalled();
  });

  it('as outras regras continuam: 12 h, usuário ativo', async () => {
    const { prisma } = fakePrisma([], true);
    const old = sessionOf(freshSupport);
    old.session.createdAt = new Date(Date.now() - 13 * 60 * 60 * 1000);
    expect(await resolveSession(prisma, old, consoleNode)).toBeUndefined();
    expect(await resolveSession(prisma, sessionOf({ status: 'disabled' }), consoleNode)).toBeUndefined();
  });

  it('fora do nó do cliente e sem a marca, nada muda: a senha temporária pede a troca, e o MFA continua pendente', async () => {
    const { prisma } = fakePrisma([], false);
    const auth = await resolveSession(prisma, sessionOf(freshSupport));
    expect(auth).toMatchObject({ mfaEnabled: false, mustChangePassword: true });
    expect(auth).not.toHaveProperty('consoleMfa');
    const expired = sessionOf({ ...freshSupport, temporaryPasswordExpiresAt: new Date(Date.now() - 60_000) });
    expect(await resolveSession(prisma, expired)).toBeUndefined();
  });
});
