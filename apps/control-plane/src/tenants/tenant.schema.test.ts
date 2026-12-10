import { describe, expect, it } from 'vitest';
import { demoTenant } from '../../test/support/tenant-store-contract.js';
import { checkoutRequestSchema } from '../checkout/checkout.schema.js';
import {
  billingModeOf,
  COMPANY_NAME_MAX_LENGTH,
  companyNameSchema,
  hostingOf,
  isReservableSlug,
  MODE_OF_HOSTING,
  publicSubdomainOf,
  publicSubdomainsHeldBy,
  slugDocumentSchema,
  slugSchema,
  tenantSchema,
} from './tenant.schema.js';

describe('nome da empresa (razão social)', () => {
  const longest = `Ação & "Filhos" ${'Comércio '.repeat(11)}Ltda.`;

  it('até 120 caracteres, o limite do nó (`Tenant.name`), sem espaço nas pontas', () => {
    expect(COMPANY_NAME_MAX_LENGTH).toBe(120);
    expect(longest).toHaveLength(120);
    expect(companyNameSchema.parse(longest)).toBe(longest);
    expect(companyNameSchema.parse(` ${longest}\u00a0`)).toBe(longest);
    expect(companyNameSchema.parse('AB')).toBe('AB');
  });

  it('recusa 121 caracteres, menos de 2, quebra de linha e outro controle, com a mensagem em português', () => {
    const tooLong = companyNameSchema.safeParse(`${longest}x`);
    expect(tooLong.success).toBe(false);
    expect(tooLong.error?.issues[0]?.message).toBe('nome da empresa longo demais: no máximo 120 caracteres');
    const tooShort = companyNameSchema.safeParse(' A ');
    expect(tooShort.error?.issues[0]?.message).toBe('nome da empresa curto demais: no mínimo 2 caracteres');
    for (const name of ['Cliente\nDemo', 'Cliente\tDemo', 'Cliente\u0000Demo', 'Cliente\u007fDemo']) {
      expect(companyNameSchema.safeParse(name).error?.issues[0]?.message, JSON.stringify(name)).toBe(
        'caracteres inválidos',
      );
    }
  });

  it('o checkout usa a mesma regra', () => {
    expect(checkoutRequestSchema.shape.companyName).toBe(companyNameSchema);
  });
});

describe('subdomínio do cliente', () => {
  it('aceita 3 a 16 caracteres, começando por letra e sem terminar em traço', () => {
    for (const slug of ['abc', 'cliente-demo-a', 'a1-b2', 'abcdefghijklmnop']) {
      expect(slugSchema.safeParse(slug).success, slug).toBe(true);
    }
  });

  it('recusa formato errado', () => {
    for (const slug of ['ab', 'abcdefghijklmnopq', '1abc', 'abc-', 'Abc', 'ab_c', 'ab.c', '']) {
      expect(slugSchema.safeParse(slug).success, slug).toBe(false);
    }
  });

  it('recusa traços nas posições 3 e 4 juntos (xn-- e afins), como o painel', () => {
    for (const slug of ['xn--abc', 'ab--cd', 'zz--']) {
      expect(slugSchema.safeParse(slug).success, slug).toBe(false);
    }
    // Um traço só nessas posições, ou dois traços em outro lugar, continua valendo.
    for (const slug of ['ab-cd', 'abc-d', 'abc--d']) {
      expect(slugSchema.safeParse(slug).success, slug).toBe(true);
    }
  });

  it('a lista reservada fica de fora mesmo no formato certo', () => {
    expect(isReservableSlug('verax')).toBe(false);
    expect(isReservableSlug('cliente-demo-a')).toBe(true);
    expect(isReservableSlug('xn--abc')).toBe(false);
  });
});

describe('modo de cobrança (billing.mode)', () => {
  const at = new Date('2026-11-05T12:00:00.000Z');
  const base = { ...demoTenant(), state: 'pending', stateUpdatedAt: at, createdAt: at, updatedAt: at };

  it('sem o campo é stripe (os clientes de antes não mudam); contract é o contrato direto do console', () => {
    expect(billingModeOf(tenantSchema.parse(base))).toBe('stripe');
    const { consent: _consent, stripe: _stripe, ...contract } = base;
    const parsed = tenantSchema.parse({ ...contract, billing: { mode: 'contract' } });
    expect(billingModeOf(parsed)).toBe('contract');
    expect(parsed.stripe).toBeUndefined();
    expect(billingModeOf(tenantSchema.parse({ ...base, billing: { mode: 'stripe' } }))).toBe('stripe');
  });

  it('outro modo é recusado na leitura', () => {
    expect(tenantSchema.safeParse({ ...base, billing: { mode: 'boleto' } }).success).toBe(false);
  });
});

describe('onde o ambiente roda (hosting)', () => {
  const at = new Date('2026-11-06T12:00:00.000Z');
  const base = { ...demoTenant(), state: 'pending', stateUpdatedAt: at, createdAt: at, updatedAt: at };
  const { consent: _consent, stripe: _stripe, ...withoutStripe } = base;
  const contract = {
    ...withoutStripe,
    billing: { mode: 'contract' },
    configuration: { ...base.configuration, mode: 'self_hosted' },
  };

  function paths(input: unknown): string[] {
    const result = tenantSchema.safeParse(input);
    return result.success ? [] : result.error.issues.map((issue) => issue.path.join('.'));
  }

  it('sem o campo é a infraestrutura da Verax (todo cliente do site e os contratos de antes)', () => {
    expect(hostingOf(tenantSchema.parse(base))).toBe('verax');
    const parsed = tenantSchema.parse({
      ...contract,
      hosting: 'customer',
      state: 'waiting_customer_install',
    });
    expect(hostingOf(parsed)).toBe('customer');
    expect(MODE_OF_HOSTING).toEqual({ verax: 'managed', customer: 'self_hosted' });
  });

  it('no cliente, só contrato direto com a licença; o estado de espera da instalação, só no cliente', () => {
    expect(paths({ ...base, hosting: 'customer', configuration: contract.configuration })).toEqual([
      'hosting',
    ]);
    expect(paths({ ...contract, hosting: 'customer', configuration: base.configuration })).toEqual([
      'configuration.mode',
    ]);
    expect(paths({ ...contract, state: 'waiting_customer_install' })).toEqual(['state']);
    expect(paths({ ...base, hosting: 'nuvem' })).toEqual(['hosting']);
  });
});

describe('subdomínio público (publicSubdomain)', () => {
  const at = new Date('2026-12-10T12:00:00.000Z');
  const base = { ...demoTenant(), state: 'pending', stateUpdatedAt: at, createdAt: at, updatedAt: at };
  const previous = { subdomain: 'cliente-demo-a', until: at, by: 'dono@example.com' };

  function paths(input: unknown): string[] {
    const result = tenantSchema.safeParse(input);
    return result.success ? [] : result.error.issues.map((issue) => issue.path.join('.'));
  }

  it('sem o campo, o endereço é o slug; com ele, o subdomínio público, e o slug continua o id interno', () => {
    const plain = tenantSchema.parse(base);
    expect(publicSubdomainOf(plain)).toBe('cliente-demo-a');
    expect(publicSubdomainsHeldBy(plain)).toEqual(['cliente-demo-a']);
    const hashed = tenantSchema.parse({
      ...base,
      publicSubdomain: 'k3m9q2xa',
      previousPublicSubdomains: [previous],
    });
    expect(hashed.slug).toBe('cliente-demo-a');
    expect(publicSubdomainOf(hashed)).toBe('k3m9q2xa');
    expect(publicSubdomainsHeldBy(hashed)).toEqual(['k3m9q2xa', 'cliente-demo-a']);
  });

  it('a regra do subdomínio; igual ao slug, só a ausência; os anteriores sem o de agora e sem repetir', () => {
    expect(paths({ ...base, publicSubdomain: 'xn--abc' })).toEqual(['publicSubdomain']);
    expect(paths({ ...base, publicSubdomain: 'Abc' })).toEqual(['publicSubdomain']);
    expect(paths({ ...base, publicSubdomain: 'cliente-demo-a' })).toEqual(['publicSubdomain']);
    expect(
      paths({ ...base, publicSubdomain: 'k3m9q2xa', previousPublicSubdomains: [previous, previous] }),
    ).toEqual(['previousPublicSubdomains']);
    expect(
      paths({ ...base, previousPublicSubdomains: [{ ...previous, subdomain: 'cliente-demo-a' }] }),
    ).toEqual(['previousPublicSubdomains']);
    expect(paths({ ...base, publicSubdomain: 'k3m9q2xa', extra: true })).toEqual(['']);
  });

  it('na célula, o endereço é o slug (o canal amarra os hosts a ele)', () => {
    const placement = { kind: 'cell', cellId: 'cel-01' };
    expect(paths({ ...base, placement })).toEqual([]);
    expect(paths({ ...base, placement, publicSubdomain: 'k3m9q2xa' })).toEqual(['publicSubdomain']);
  });

  it('o registro marca o endereço público, sem mudar a regra de quem está livre', () => {
    expect(
      slugDocumentSchema.parse({
        state: 'taken',
        tenantId: '01JC0000000000000000000A01',
        publicAddress: true,
        updatedAt: at,
      }),
    ).toMatchObject({ publicAddress: true });
    expect(
      slugDocumentSchema.safeParse({ state: 'taken', publicAddress: false, updatedAt: at }).success,
    ).toBe(false);
  });
});

describe('valores do contrato direto (contractPricing)', () => {
  const at = new Date('2026-11-17T12:00:00.000Z');
  const base = { ...demoTenant(), state: 'pending', stateUpdatedAt: at, createdAt: at, updatedAt: at };
  const { consent: _consent, stripe: _stripe, ...withoutStripe } = base;
  const contract = { ...withoutStripe, billing: { mode: 'contract' } };
  // FICTÍCIOS: a referência é o mensal da cotação gravada; o contratado, um negociado qualquer.
  const reference = { monthlyTotal: base.pricing.monthlyTotal, additionalGbDayAmount: 30_000 };
  const contracted = { monthlyTotal: base.pricing.monthlyTotal - 100, additionalGbDayAmount: 25_000 };

  function paths(input: unknown): string[] {
    const result = tenantSchema.safeParse(input);
    return result.success ? [] : result.error.issues.map((issue) => issue.path.join('.'));
  }

  it('opcional: um contrato direto de antes do campo continua legível; com o campo, a referência e o contratado', () => {
    expect(tenantSchema.parse(contract).contractPricing).toBeUndefined();
    expect(
      tenantSchema.parse({ ...contract, contractPricing: { reference, contracted } }).contractPricing,
    ).toEqual({
      reference,
      contracted,
    });
  });

  it('só no contrato direto, com a referência igual ao mensal da cotação, e estrito', () => {
    expect(paths({ ...base, contractPricing: { reference, contracted } })).toEqual(['contractPricing']);
    expect(
      paths({
        ...contract,
        contractPricing: {
          reference: { ...reference, monthlyTotal: reference.monthlyTotal + 1 },
          contracted,
        },
      }),
    ).toEqual(['contractPricing.reference.monthlyTotal']);
    expect(paths({ ...contract, contractPricing: { reference, contracted, extra: 1 } })).toEqual([
      'contractPricing',
    ]);
    expect(
      paths({ ...contract, contractPricing: { reference, contracted: { ...contracted, monthlyTotal: 0 } } }),
    ).toEqual(['contractPricing.contracted.monthlyTotal']);
  });
});
