import {
  type AccessReview,
  accessReviewDecisionInputSchema,
  accessReviewDueAt,
  type AccessReviewItem,
  type AccessReviewPerson,
  accessReviewSchema,
  accessReviewState,
  type AccessReviewStatusView,
  type AccessReviewSummary,
  MAX_ACCESS_REVIEW_HISTORY,
  type Permission,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const DAY = 24 * 60 * 60 * 1000;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code && { code }) }, { status });

let sequence = 0;
const newId = (): string =>
  `018f2c1e-0000-7000-8000-${(0xac0000 + (sequence += 1)).toString(16).padStart(12, '0')}`;

/** Quem administra o cliente fictício (nome de exemplo). */
const CARLA: AccessReviewPerson = { id: 'demo-admin_cliente', name: 'Carla Mendes' };
/** A conta Cloudflare da demonstração (a mesma de `mocks/admin.ts`). */
const CLOUDFLARE_ACCOUNT = 'd0e0000000000000000000000000a1fa';
const GAPS: AccessReview['gaps'] = [
  { code: 'iam_policies_not_read', accountId: null },
  { code: 'credential_report_not_read', accountId: null },
  { code: 'cloudflare_members_not_read', accountId: null },
];

type Seed = Pick<AccessReviewItem, 'kind' | 'accountId' | 'identifier' | 'label' | 'reasons'> & {
  decision?: { value: AccessReviewItem['decision']; justification: string | null; daysAgo: number };
};

function item(seed: Seed, now: Date): AccessReviewItem {
  const decided = seed.decision;
  return {
    id: newId(),
    kind: seed.kind,
    accountId: seed.accountId,
    identifier: seed.identifier,
    label: seed.label,
    reasons: seed.reasons,
    decision: decided?.value ?? null,
    justification: decided?.justification ?? null,
    decidedAt: decided ? new Date(now.getTime() - decided.daysAgo * DAY).toISOString() : null,
    decidedBy: decided ? CARLA : null,
  };
}

function withCounts(review: Omit<AccessReview, 'total' | 'decided' | 'keep' | 'remove'>): AccessReview {
  return accessReviewSchema.parse({
    ...review,
    total: review.items.length,
    decided: review.items.filter((entry) => entry.decision !== null).length,
    keep: review.items.filter((entry) => entry.decision === 'keep').length,
    remove: review.items.filter((entry) => entry.decision === 'remove').length,
  });
}

/**
 * A revisão de acessos da Alfa: uma concluída há 100 dias (por isso vencida) e uma em andamento, iniciada hoje, com
 * parte das identidades já decidida. Contas, ARNs, e-mails e nomes fictícios.
 */
function demoReviews(now: Date): AccessReview[] {
  const at = (days: number) => new Date(now.getTime() - days * DAY).toISOString();
  const keep = (justification: string, daysAgo = 0) => ({ value: 'keep' as const, justification, daysAgo });
  const remove = (justification: string | null, daysAgo = 0) => ({
    value: 'remove' as const,
    justification,
    daysAgo,
  });
  const seeds = (list: Seed[]) => list.map((seed) => item(seed, now));
  const done = withCounts({
    id: newId(),
    status: 'completed',
    startedAt: at(103),
    startedBy: CARLA,
    completedAt: at(100),
    completedBy: CARLA,
    gaps: GAPS,
    items: seeds([
      {
        kind: 'aws_root',
        accountId: '111111111111',
        identifier: 'arn:aws:iam::111111111111:root',
        label: 'Root da conta 111111111111',
        reasons: ['root_account'],
        decision: keep('Só com MFA físico, guardado no cofre.', 101),
      },
      {
        kind: 'iam_user',
        accountId: '111111111111',
        identifier: 'arn:aws:iam::111111111111:user/deploy-ci',
        label: 'deploy-ci',
        reasons: ['old_access_key'],
        decision: keep('Pipeline de deploy; chave troca no próximo trimestre.', 101),
      },
      {
        kind: 'iam_user',
        accountId: '111111111111',
        identifier: 'arn:aws:iam::111111111111:user/estagiario-2025',
        label: 'estagiario-2025',
        reasons: ['console_without_mfa', 'unused_access_key'],
        decision: remove('Contrato encerrado.', 101),
      },
      {
        kind: 'iam_role',
        accountId: '222222222222',
        identifier: 'arn:aws:iam::222222222222:role/AdminLegado',
        label: 'AdminLegado',
        reasons: ['admin_granted'],
        decision: keep('Migração em curso até o fim do ano.', 100),
      },
      {
        kind: 'panel_admin',
        accountId: null,
        identifier: 'admin@clientedemo.com.br',
        label: 'Carla Mendes',
        reasons: ['panel_admin'],
        decision: keep('Responsável pela segurança.', 100),
      },
      {
        kind: 'panel_admin',
        accountId: null,
        identifier: 'antigo.ti@clientedemo.com.br',
        label: 'Paulo Teixeira',
        reasons: ['panel_admin', 'panel_without_mfa'],
        decision: remove(null, 100),
      },
    ]),
  });
  const current = withCounts({
    id: newId(),
    status: 'in_progress',
    startedAt: at(0),
    startedBy: CARLA,
    completedAt: null,
    completedBy: null,
    gaps: GAPS,
    items: seeds([
      {
        kind: 'aws_root',
        accountId: '111111111111',
        identifier: 'arn:aws:iam::111111111111:root',
        label: 'Root da conta 111111111111',
        reasons: ['root_account', 'root_used', 'root_without_mfa'],
      },
      {
        kind: 'aws_root',
        accountId: '222222222222',
        identifier: 'arn:aws:iam::222222222222:root',
        label: 'Root da conta 222222222222',
        reasons: ['root_account'],
        decision: keep('Só com MFA físico, guardado no cofre.'),
      },
      {
        kind: 'iam_user',
        accountId: '111111111111',
        identifier: 'arn:aws:iam::111111111111:user/deploy-ci',
        label: 'deploy-ci',
        reasons: ['old_access_key'],
        decision: keep('Pipeline de deploy; chave troca em janeiro.'),
      },
      {
        kind: 'iam_role',
        accountId: '222222222222',
        identifier: 'arn:aws:iam::222222222222:role/AdminLegado',
        label: 'AdminLegado',
        reasons: ['admin_granted'],
        decision: remove('Migração concluída; o papel não é mais usado.'),
      },
      {
        kind: 'iam_user',
        accountId: '222222222222',
        identifier: 'arn:aws:iam::222222222222:user/ana.souza',
        label: 'ana.souza',
        reasons: ['console_without_mfa'],
      },
      {
        kind: 'iam_group',
        accountId: '111111111111',
        identifier: 'group/Operacao',
        label: 'Operacao',
        reasons: ['iam_full_granted'],
      },
      {
        kind: 'cloudflare_member',
        accountId: CLOUDFLARE_ACCOUNT,
        identifier: 'member:3f2c9a7e0b1d4c5e8f9a0b1c2d3e4f5a',
        label: 'Membro 3f2c9a7e',
        reasons: ['cloudflare_admin_granted'],
      },
      {
        kind: 'panel_admin',
        accountId: null,
        identifier: 'admin@clientedemo.com.br',
        label: 'Carla Mendes',
        reasons: ['panel_admin'],
      },
      {
        kind: 'panel_admin',
        accountId: null,
        identifier: 'ti@clientedemo.com.br',
        label: 'Rafael Lima',
        reasons: ['panel_admin', 'panel_without_mfa'],
      },
    ]),
  });
  return [current, done];
}

/** A foto nova de "Iniciar revisão": as mesmas identidades de hoje, todas pendentes. */
function freshItems(store: readonly AccessReview[], now: Date): AccessReviewItem[] {
  const latest = store[0];
  const source = latest?.items ?? [];
  return source.map((entry) =>
    item(
      {
        kind: entry.kind,
        accountId: entry.accountId,
        identifier: entry.identifier,
        label: entry.label,
        reasons: entry.reasons,
      },
      now,
    ),
  );
}

function summaryOf(review: AccessReview): AccessReviewSummary {
  const { gaps: _gaps, items: _items, ...summary } = review;
  return summary;
}

function statusOf(reviews: readonly AccessReview[], now: Date): AccessReviewStatusView {
  const last = reviews.find((review) => review.status === 'completed') ?? null;
  const inProgress = reviews.find((review) => review.status === 'in_progress') ?? null;
  const completedAt = last?.completedAt ? new Date(last.completedAt) : null;
  return {
    state: accessReviewState(completedAt, now),
    lastCompletedAt: last?.completedAt ?? null,
    lastCompletedBy: last?.completedBy ?? null,
    dueAt: completedAt ? accessReviewDueAt(completedAt).toISOString() : null,
    identities: last?.total ?? 0,
    toRemove: last?.remove ?? 0,
    inProgress: inProgress ? summaryOf(inProgress) : null,
  };
}

/**
 * A revisão trimestral dos acessos privilegiados na demonstração (`/v1/access-reviews`), com as regras da API: lê quem
 * administra (a equipe da Verax com um cliente escolhido); só o administrador do cliente inicia, decide e conclui; uma
 * revisão por vez; concluir pede todas as identidades decididas.
 */
export function createAccessReviewHandlers(state: MockState) {
  const now = new Date();
  const stores = new Map<string, AccessReview[]>();
  const reviewsOf = (tenantId: string): AccessReview[] => {
    let reviews = stores.get(tenantId);
    if (!reviews) {
      reviews = tenantId === DEMO_TENANTS[0]?.id ? demoReviews(now) : [];
      stores.set(tenantId, reviews);
    }
    return reviews;
  };

  type Check = { ok: false; error: Response } | { ok: true; tenantId: string; person: AccessReviewPerson };
  const scoped = (permission: Permission, request?: Request): Check => {
    const me = state.me;
    if (!me) return { ok: false, error: problem(401, 'Não autenticado') };
    if (!me.permissions.includes(permission)) return { ok: false, error: problem(403, 'Sem permissão') };
    if (request && request.headers.get('X-CSRF-Token') === null) {
      return { ok: false, error: problem(403, 'CSRF', 'CSRF_INVALID') };
    }
    if (!me.scopeTenantId)
      return { ok: false, error: problem(409, 'Selecione um cliente', 'TENANT_REQUIRED') };
    // Só o administrador do cliente escreve; a equipe da Verax acompanha.
    if (request && me.role !== 'admin_cliente') {
      return { ok: false, error: problem(403, 'Só o administrador do cliente decide a revisão') };
    }
    const person = me.userId === CARLA.id ? CARLA : { id: me.userId, name: me.email };
    return { ok: true, tenantId: me.scopeTenantId, person };
  };
  const find = (tenantId: string, id: unknown) => reviewsOf(tenantId).find((review) => review.id === id);
  const replace = (tenantId: string, review: AccessReview) => {
    const reviews = reviewsOf(tenantId);
    reviews.splice(
      reviews.findIndex((current) => current.id === review.id),
      1,
      review,
    );
  };

  return [
    http.get(url('/v1/access-reviews/status'), () => {
      const check = scoped('users:read');
      if (!check.ok) return check.error;
      return HttpResponse.json(statusOf(reviewsOf(check.tenantId), new Date()));
    }),
    http.get(url('/v1/access-reviews'), () => {
      const check = scoped('users:read');
      if (!check.ok) return check.error;
      return HttpResponse.json({
        items: reviewsOf(check.tenantId).slice(0, MAX_ACCESS_REVIEW_HISTORY).map(summaryOf),
      });
    }),
    http.get(url('/v1/access-reviews/:id'), ({ params }) => {
      const check = scoped('users:read');
      if (!check.ok) return check.error;
      const review = find(check.tenantId, params['id']);
      return review ? HttpResponse.json(review) : problem(404, 'Revisão não encontrada');
    }),
    http.post(url('/v1/access-reviews'), ({ request }) => {
      const check = scoped('users:write', request);
      if (!check.ok) return check.error;
      const reviews = reviewsOf(check.tenantId);
      if (reviews.some((review) => review.status === 'in_progress')) {
        return problem(409, 'Já existe uma revisão em andamento');
      }
      const started = new Date();
      const review = withCounts({
        id: newId(),
        status: 'in_progress',
        startedAt: started.toISOString(),
        startedBy: check.person,
        completedAt: null,
        completedBy: null,
        gaps: GAPS,
        items: freshItems(reviews, started),
      });
      reviews.unshift(review);
      return HttpResponse.json(review, { status: 201 });
    }),
    http.patch(url('/v1/access-reviews/:id/items/:itemId'), async ({ params, request }) => {
      const check = scoped('users:write', request);
      if (!check.ok) return check.error;
      const review = find(check.tenantId, params['id']);
      const target = review?.items.find((entry) => entry.id === params['itemId']);
      if (!review || !target) return problem(404, 'Identidade não encontrada');
      if (review.status !== 'in_progress') return problem(409, 'A revisão já foi concluída');
      const input = accessReviewDecisionInputSchema.safeParse(await request.json().catch(() => undefined));
      if (!input.success) return problem(400, 'Dados inválidos');
      const updated: AccessReviewItem = {
        ...target,
        decision: input.data.decision,
        justification: input.data.justification ?? null,
        decidedAt: new Date().toISOString(),
        decidedBy: check.person,
      };
      replace(
        check.tenantId,
        withCounts({
          ...review,
          items: review.items.map((entry) => (entry.id === target.id ? updated : entry)),
        }),
      );
      return HttpResponse.json(updated);
    }),
    http.post(url('/v1/access-reviews/:id/complete'), ({ params, request }) => {
      const check = scoped('users:write', request);
      if (!check.ok) return check.error;
      const review = find(check.tenantId, params['id']);
      if (!review) return problem(404, 'Revisão não encontrada');
      if (review.status !== 'in_progress') return problem(409, 'A revisão já foi concluída');
      const pending = review.total - review.decided;
      if (pending > 0) return problem(409, `Falta decidir ${pending} identidade(s)`);
      const completed = withCounts({
        ...review,
        status: 'completed',
        completedAt: new Date().toISOString(),
        completedBy: check.person,
      });
      replace(check.tenantId, completed);
      return HttpResponse.json(completed);
    }),
  ];
}
