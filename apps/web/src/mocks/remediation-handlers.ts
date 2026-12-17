import {
  addMonths,
  type Author,
  canRemediation,
  isRemediationOverdue,
  monthsFrom,
  type PostureCheck,
  postureFindingKey,
  REMEDIATION_OPEN_STATUSES,
  REMEDIATION_PRIORITIES,
  type RemediationAction,
  remediationActionCreateSchema,
  type RemediationActionDetail,
  remediationActionListQuerySchema,
  remediationActionUpdateSchema,
  remediationAssigneeUpdateSchema,
  type RemediationChange,
  remediationCurrentMonth,
  type RemediationEvent,
  remediationPlanQuerySchema,
  remediationStatusUpdateSchema,
  remediationSummaryQuerySchema,
  remediationToday,
  type RiskAcceptance,
  riskAcceptanceCreateSchema,
  riskAcceptanceListQuerySchema,
  riskAcceptanceState,
  type Role,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_TENANTS } from './fixtures';
import { DEMO_INCIDENTS } from './findings-fixtures';
import type { MockState } from './handlers';
import { demoPosture } from './posture';

const url = (path: string): string => `${API_URL}${path}`;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

const DAY = 86_400_000;

/**
 * As pessoas da demonstração que podem ser responsáveis. O administrador e o analista são os da sessão de demonstração
 * (`demoMe`), com o nome das pessoas da Alfa: assim o analista vê "as minhas" e atualiza o status delas.
 */
const PEOPLE: Readonly<Record<string, Author[]>> = {
  [DEMO_TENANTS[0]?.id ?? '']: [
    { id: 'demo-admin_cliente', name: 'Marina Alves' },
    { id: 'demo-analista_cliente', name: 'Ana Souza' },
    { id: 'demo-joao.lima', name: 'João Lima' },
    { id: 'demo-leitura', name: 'Diretoria' },
  ],
  [DEMO_TENANTS[1]?.id ?? '']: [{ id: 'demo-rafael.costa', name: 'Rafael Costa' }],
};
const VERAX: Author = { id: 'demo-admin_verax', name: 'Equipe Verax' };

interface Store {
  actions: RemediationAction[];
  history: Map<string, RemediationEvent[]>;
  acceptances: RiskAcceptance[];
}
/** Os planos de correção dos clientes fictícios, por cliente. */
export type RemediationStores = Map<string, Store>;

let sequence = 0;
const nextId = (prefix: string) =>
  `018f2c1e-0000-7000-8000-${prefix}${(sequence += 1).toString(16).padStart(8, '0')}`;

/** A data `AAAA-MM-DD` daqui a `days` dias (negativo é atrás). */
const dayFrom = (now: Date, days: number) => remediationToday(new Date(now.getTime() + days * DAY));
const at = (now: Date, days: number) => new Date(now.getTime() + days * DAY).toISOString();

/** O plano da Alfa: ações de meses diferentes, duas atrasadas, feitas no mês e um risco aceito. */
export function demoRemediation(now: Date = new Date()): Map<string, Store> {
  const alfa = DEMO_TENANTS[0]?.id ?? '';
  const people = PEOPLE[alfa] ?? [];
  const [marina, ana, joao] = people;
  const month = remediationCurrentMonth(now);
  const failures: PostureCheck[] = demoPosture(now).get(alfa)?.checks ?? [];
  const finding = (index: number) => failures[index % Math.max(1, failures.length)];
  const postureOrigin = (index: number): RemediationAction['origin'] => {
    const item = finding(index);
    return item
      ? { kind: 'posture_finding', id: postureFindingKey(item), label: item.title }
      : { kind: 'manual', id: null, label: null };
  };
  const action = (
    spec: Partial<RemediationAction> & Pick<RemediationAction, 'title' | 'priority' | 'dueDate'>,
  ): RemediationAction => {
    const status = spec.status ?? 'todo';
    return {
      id: nextId('0000'),
      description: '',
      origin: { kind: 'manual', id: null, label: null },
      assignee: null,
      targetMonth: spec.dueDate.slice(0, 7),
      overdue: false,
      completedAt: status === 'done' ? at(now, -3) : null,
      createdBy: VERAX,
      createdAt: at(now, -40),
      updatedAt: at(now, -2),
      ...spec,
      status,
    };
  };
  const actions: RemediationAction[] = [
    action({
      title: 'Ativar o MFA da conta root',
      description: 'Ligar o MFA por chave física na conta root e guardar a chave no cofre.',
      priority: 'critical',
      origin: postureOrigin(0),
      assignee: marina ?? null,
      dueDate: dayFrom(now, -6),
      targetMonth: month,
      status: 'in_progress',
    }),
    action({
      title: 'Fechar a porta 22 para a internet',
      description: 'Trocar o acesso SSH aberto pelo Session Manager.',
      priority: 'high',
      origin: postureOrigin(1),
      assignee: joao ?? null,
      dueDate: dayFrom(now, -2),
      targetMonth: month,
    }),
    action({
      title: 'Trocar a chave de acesso exposta',
      description: 'Desativar a chave usada no incidente e criar outra no cofre de segredos.',
      priority: 'critical',
      origin: {
        kind: 'incident',
        id: DEMO_INCIDENTS.chaveComprometida,
        label: 'Chave de acesso usada de fora do Brasil',
      },
      assignee: ana ?? null,
      dueDate: dayFrom(now, -4),
      targetMonth: month,
      status: 'done',
    }),
    action({
      title: 'Bloquear o acesso público ao bucket do site',
      priority: 'high',
      origin: postureOrigin(2),
      assignee: ana ?? null,
      dueDate: dayFrom(now, 10),
      targetMonth: month,
    }),
    action({
      title: 'Ligar o GuardDuty em todas as regiões',
      priority: 'medium',
      dueDate: `${addMonths(month, 1)}-15`,
      assignee: marina ?? null,
    }),
    action({
      title: 'Política de senha do IAM com 14 caracteres',
      priority: 'medium',
      origin: postureOrigin(3),
      dueDate: `${addMonths(month, 2)}-10`,
    }),
    action({
      title: 'Criptografia dos volumes EBS por padrão',
      priority: 'low',
      dueDate: `${addMonths(month, 4)}-20`,
    }),
    action({
      title: 'Treinamento de phishing para a equipe',
      description: 'Uma sessão curta, com teste simulado depois.',
      priority: 'low',
      dueDate: `${addMonths(month, 6)}-28`,
    }),
    action({
      title: 'Rotacionar os segredos do banco de dados',
      priority: 'medium',
      dueDate: `${addMonths(month, 9)}-05`,
    }),
    action({
      title: 'Revisar quem é administrador na AWS',
      priority: 'high',
      dueDate: `${addMonths(month, 3)}-12`,
      status: 'cancelled',
    }),
  ];
  const history = new Map<string, RemediationEvent[]>(
    actions.map((item) => [
      item.id,
      [
        ...(item.status === 'done' || item.status === 'in_progress'
          ? [
              {
                id: nextId('ee00'),
                at: item.updatedAt,
                actor: item.assignee,
                kind: 'status' as const,
                changes: [{ field: 'status' as const, from: 'todo', to: item.status }],
                note: null,
              },
            ]
          : []),
        {
          id: nextId('ee00'),
          at: item.createdAt,
          actor: VERAX,
          kind: 'created' as const,
          changes: [],
          note: null,
        },
      ],
    ]),
  );
  const accepted = finding(4);
  const acceptances: RiskAcceptance[] = accepted
    ? [
        {
          id: nextId('aa00'),
          subject: { kind: 'posture_finding', id: postureFindingKey(accepted), label: accepted.title },
          justification: 'Bucket de arquivos públicos do site, sem dado pessoal. Revisar na troca do CDN.',
          acceptedBy: marina ?? null,
          acceptedAt: at(now, -20),
          expiresAt: at(now, 160),
          revokedAt: null,
          revokedBy: null,
          state: 'active',
        },
      ]
    : [];
  return new Map([[alfa, { actions, history, acceptances }]]);
}

const PRIORITY_RANK = new Map(REMEDIATION_PRIORITIES.map((priority, index) => [priority, index]));
const byPriority = (a: RemediationAction, b: RemediationAction) =>
  (PRIORITY_RANK.get(a.priority) ?? 0) - (PRIORITY_RANK.get(b.priority) ?? 0) ||
  a.dueDate.localeCompare(b.dueDate) ||
  a.id.localeCompare(b.id);

/** O plano do cliente no mock: vazio na primeira vez. */
function storeOf(stores: Map<string, Store>, tenantId: string): Store {
  const found = stores.get(tenantId);
  if (found) return found;
  const store: Store = { actions: [], history: new Map(), acceptances: [] };
  stores.set(tenantId, store);
  return store;
}

/** A ação com o "atrasada" de hoje, como a API calcula. */
const overdueView = (action: RemediationAction): RemediationAction => ({
  ...action,
  overdue: isRemediationOverdue(action, remediationToday()),
});

/**
 * As correções ligadas a um incidente, na ordem da lista (prioridade e prazo) e até `limit`, com o total: o que a
 * exportação do incidente leva (`GET /v1/incidents/:id/export`).
 */
export function demoIncidentRemediations(
  stores: RemediationStores,
  tenantId: string,
  incidentId: string,
  limit: number,
): { items: RemediationAction[]; total: number } {
  const items = storeOf(stores, tenantId)
    .actions.filter((action) => action.origin.kind === 'incident' && action.origin.id === incidentId)
    .map(overdueView)
    .sort(byPriority);
  return { items: items.slice(0, limit), total: items.length };
}

/** O plano de correções e o aceite de risco do modo mock, com o contrato da API e as mesmas regras de papel. */
export function createRemediationHandlers(state: MockState, stores: RemediationStores = demoRemediation()) {
  const scoped = () => {
    if (!state.me) return { error: problem(401, 'Sessão expirada') } as const;
    if (!state.me.permissions.includes('posture:read'))
      return { error: problem(403, 'Acesso negado') } as const;
    const tenantId = state.me.scopeTenantId;
    if (!tenantId) return { error: problem(400, 'Escolha um cliente', 'TENANT_REQUIRED') } as const;
    return { tenantId, store: storeOf(stores, tenantId), me: state.me } as const;
  };
  const view = overdueView;
  const acceptanceView = (acceptance: RiskAcceptance): RiskAcceptance => ({
    ...acceptance,
    state: riskAcceptanceState(acceptance),
  });
  const actorOf = (me: { userId: string; role: Role }, tenantId: string): Author =>
    me.role === 'admin_verax'
      ? VERAX
      : ((PEOPLE[tenantId] ?? []).find((person) => person.id === me.userId) ?? {
          id: me.userId,
          name: 'Você',
        });
  const record = (
    store: Store,
    action: RemediationAction,
    actor: Author,
    kind: RemediationEvent['kind'],
    changes: RemediationChange[],
    note: string | null = null,
  ) => {
    const events = store.history.get(action.id) ?? [];
    events.unshift({ id: nextId('ee00'), at: new Date().toISOString(), actor, kind, changes, note });
    store.history.set(action.id, events);
  };
  const forbidden = () => problem(403, 'Seu papel não permite esta mudança na ação de correção');
  const detail = (store: Store, action: RemediationAction): RemediationActionDetail => ({
    ...view(action),
    history: store.history.get(action.id) ?? [],
  });

  return [
    http.get(url('/v1/remediation-actions'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = remediationActionListQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const q = query.data;
      const items = scope.store.actions
        .map(view)
        .filter(
          (item) =>
            (!q.status || item.status === q.status) &&
            (q.overdue !== 'true' || item.overdue) &&
            (q.mine !== 'true' || item.assignee?.id === scope.me.userId) &&
            (!q.originKind || item.origin.kind === q.originKind) &&
            (!q.originId || item.origin.id === q.originId),
        )
        .sort(byPriority);
      const start = (q.page - 1) * q.pageSize;
      return HttpResponse.json({
        items: items.slice(start, start + q.pageSize),
        page: q.page,
        pageSize: q.pageSize,
        total: items.length,
      });
    }),
    http.get(url('/v1/remediation-actions/assignees'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      return HttpResponse.json({ items: PEOPLE[scope.tenantId] ?? [] });
    }),
    http.get(url('/v1/remediation-actions/:id'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const action = scope.store.actions.find((item) => item.id === params['id']);
      if (!action) return problem(404, 'Ação de correção não encontrada');
      return HttpResponse.json(detail(scope.store, action));
    }),
    http.post(url('/v1/remediation-actions'), async ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canRemediation(scope.me.role, 'plan')) return forbidden();
      const body = remediationActionCreateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const input = body.data;
      const now = new Date().toISOString();
      const action: RemediationAction = {
        id: nextId('0000'),
        title: input.title,
        description: input.description,
        priority: input.priority,
        origin: { kind: input.origin.kind, id: input.origin.id ?? null, label: input.origin.label ?? null },
        assignee: null,
        dueDate: input.dueDate,
        targetMonth: input.targetMonth ?? input.dueDate.slice(0, 7),
        status: 'todo',
        overdue: false,
        completedAt: null,
        createdBy: VERAX,
        createdAt: now,
        updatedAt: now,
      };
      scope.store.actions.push(action);
      record(scope.store, action, VERAX, 'created', []);
      return HttpResponse.json(view(action), { status: 201 });
    }),
    http.patch(url('/v1/remediation-actions/:id'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canRemediation(scope.me.role, 'plan')) return forbidden();
      const action = scope.store.actions.find((item) => item.id === params['id']);
      if (!action) return problem(404, 'Ação de correção não encontrada');
      const body = remediationActionUpdateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const changes: RemediationChange[] = [];
      for (const field of ['title', 'description', 'priority', 'dueDate', 'targetMonth'] as const) {
        const to = body.data[field];
        if (to !== undefined && to !== action[field]) changes.push({ field, from: action[field], to });
      }
      Object.assign(action, body.data, { updatedAt: new Date().toISOString() });
      record(scope.store, action, VERAX, 'planned', changes);
      return HttpResponse.json(view(action));
    }),
    http.post(url('/v1/remediation-actions/:id/assignee'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canRemediation(scope.me.role, 'assign')) return forbidden();
      const action = scope.store.actions.find((item) => item.id === params['id']);
      if (!action) return problem(404, 'Ação de correção não encontrada');
      const body = remediationAssigneeUpdateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const person =
        body.data.assigneeId === null
          ? null
          : (PEOPLE[scope.tenantId] ?? []).find((item) => item.id === body.data.assigneeId);
      if (person === undefined) return problem(422, 'Escolha um usuário ativo do cliente');
      const changes: RemediationChange[] = [
        { field: 'assignee', from: action.assignee?.name ?? null, to: person?.name ?? null },
      ];
      action.assignee = person;
      action.updatedAt = new Date().toISOString();
      record(scope.store, action, actorOf(scope.me, scope.tenantId), 'assigned', changes);
      return HttpResponse.json(view(action));
    }),
    http.post(url('/v1/remediation-actions/:id/status'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const action = scope.store.actions.find((item) => item.id === params['id']);
      if (!action) return problem(404, 'Ação de correção não encontrada');
      const body = remediationStatusUpdateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const { role, userId } = scope.me;
      const to = body.data.status;
      const allowed =
        canRemediation(role, 'status') ||
        (canRemediation(role, 'plan') &&
          (to === 'cancelled' || (to === 'todo' && action.status === 'cancelled'))) ||
        (canRemediation(role, 'ownStatus') &&
          action.assignee?.id === userId &&
          action.status !== 'cancelled' &&
          to !== 'cancelled');
      if (!allowed) return forbidden();
      if (action.status === to) return problem(409, 'A ação já está com este status');
      const changes: RemediationChange[] = [{ field: 'status', from: action.status, to }];
      action.status = to;
      action.completedAt = to === 'done' ? new Date().toISOString() : null;
      action.updatedAt = new Date().toISOString();
      record(
        scope.store,
        action,
        actorOf(scope.me, scope.tenantId),
        'status',
        changes,
        body.data.note ?? null,
      );
      return HttpResponse.json(view(action));
    }),
    http.get(url('/v1/remediation-plan'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = remediationPlanQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const from = query.data.from ?? remediationCurrentMonth();
      const months = monthsFrom(from);
      const actions = scope.store.actions.map(view).sort(byPriority);
      return HttpResponse.json({
        from,
        months: months.map((month) => ({
          month,
          actions: actions.filter((item) => item.targetMonth === month && item.status !== 'cancelled'),
        })),
        carriedOver: actions.filter(
          (item) => item.targetMonth < from && REMEDIATION_OPEN_STATUSES.includes(item.status),
        ),
      });
    }),
    http.get(url('/v1/remediation-summary'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = remediationSummaryQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const today = remediationToday();
      const month = query.data.month ?? remediationCurrentMonth();
      const actions = scope.store.actions.map(view).sort(byPriority);
      const open = actions.filter((item) => REMEDIATION_OPEN_STATUSES.includes(item.status));
      const limit = new Date(Date.now() + 30 * DAY).toISOString().slice(0, 10);
      const list = <T>(items: T[]) => ({ count: items.length, items: items.slice(0, 50) });
      return HttpResponse.json({
        month,
        asOf: today,
        open: open.length,
        done: list(
          actions.filter(
            (item) =>
              item.status === 'done' && remediationCurrentMonth(new Date(item.completedAt ?? 0)) === month,
          ),
        ),
        overdue: list(open.filter((item) => item.overdue)),
        upcoming: list(open.filter((item) => item.dueDate >= today && item.dueDate <= limit)),
        acceptances: list(
          scope.store.acceptances.map(acceptanceView).filter((item) => item.state === 'active'),
        ),
      });
    }),
    http.get(url('/v1/risk-acceptances/posture'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const active = new Map(
        scope.store.acceptances
          .map(acceptanceView)
          .filter((item) => item.subject.kind === 'posture_finding' && item.state === 'active')
          .map((item) => [item.subject.id, item]),
      );
      const posture = demoPosture().get(scope.tenantId);
      const accounts = (posture?.overview.accounts ?? []).map((account) => ({
        accountId: account.accountId,
        failed: account.failed,
        accepted: 0,
      }));
      const items: { key: string; acceptance: RiskAcceptance }[] = [];
      for (const check of posture?.checks ?? []) {
        const key = postureFindingKey(check);
        const acceptance = active.get(key);
        if (!acceptance) continue;
        const account = accounts.find((item) => item.accountId === check.accountId);
        if (account) account.accepted += 1;
        items.push({ key, acceptance });
      }
      return HttpResponse.json({ accounts, items });
    }),
    http.get(url('/v1/risk-acceptances'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const query = riskAcceptanceListQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const q = query.data;
      const items = scope.store.acceptances
        .map(acceptanceView)
        .filter(
          (item) =>
            (!q.kind || item.subject.kind === q.kind) &&
            (!q.state || item.state === q.state) &&
            (!q.subjectId || item.subject.id === q.subjectId),
        )
        .sort((a, b) => b.acceptedAt.localeCompare(a.acceptedAt));
      const start = (q.page - 1) * q.pageSize;
      return HttpResponse.json({
        items: items.slice(start, start + q.pageSize),
        page: q.page,
        pageSize: q.pageSize,
        total: items.length,
      });
    }),
    http.post(url('/v1/risk-acceptances'), async ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canRemediation(scope.me.role, 'acceptRisk')) {
        return problem(403, 'Só o administrador do cliente aceita ou revoga um risco');
      }
      const body = riskAcceptanceCreateSchema.safeParse(await request.json());
      if (!body.success) return problem(400, 'Dados inválidos');
      const { subject, justification, validityMonths } = body.data;
      const current = scope.store.acceptances
        .map(acceptanceView)
        .some(
          (item) =>
            item.subject.kind === subject.kind && item.subject.id === subject.id && item.state === 'active',
        );
      if (current) return problem(409, 'Este risco já está aceito');
      const now = new Date();
      const expires = new Date(now.getTime());
      expires.setUTCMonth(expires.getUTCMonth() + validityMonths);
      const acceptance: RiskAcceptance = {
        id: nextId('aa00'),
        subject,
        justification,
        acceptedBy: actorOf(scope.me, scope.tenantId),
        acceptedAt: now.toISOString(),
        expiresAt: expires.toISOString(),
        revokedAt: null,
        revokedBy: null,
        state: 'active',
      };
      scope.store.acceptances.push(acceptance);
      return HttpResponse.json(acceptance, { status: 201 });
    }),
    http.post(url('/v1/risk-acceptances/:id/revoke'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canRemediation(scope.me.role, 'acceptRisk')) {
        return problem(403, 'Só o administrador do cliente aceita ou revoga um risco');
      }
      const acceptance = scope.store.acceptances.find((item) => item.id === params['id']);
      if (!acceptance) return problem(404, 'Aceite de risco não encontrado');
      if (acceptanceView(acceptance).state !== 'active')
        return problem(409, 'Este aceite não está mais em vigor');
      acceptance.revokedAt = new Date().toISOString();
      acceptance.revokedBy = actorOf(scope.me, scope.tenantId);
      return HttpResponse.json(acceptanceView(acceptance));
    }),
  ];
}
