import {
  canReadDetectionRules,
  canWriteDetectionRules,
  DETECTION_LIST_ENTRIES_LIMIT,
  DETECTION_LISTS_LIMIT,
  DETECTION_OBSERVE_DEFAULT_HOURS,
  DETECTION_RULE_SPEC_SCHEMAS,
  DETECTION_RULES_LIMIT,
  type DetectionList,
  detectionListCreateSchema,
  type DetectionListEntry,
  detectionListEntriesAddSchema,
  detectionListEntriesQuerySchema,
  detectionListSchema,
  detectionListUpdateSchema,
  type DetectionRule,
  detectionRuleCreateSchema,
  detectionRuleSchema,
  type DetectionRuleSpec,
  detectionRuleUpdateSchema,
  detectionListFits,
  detectionSpecLists,
  isDetectionEntryExpiryValid,
  isDetectionRuleObserving,
  type Me,
  normalizeDetectionValue,
  type Permission,
  type SharedIntelStatus,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_TENANTS } from './fixtures';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const problem = (status: number, message: string, code?: string, details?: Record<string, number>) =>
  HttpResponse.json(
    { statusCode: status, message, ...(code ? { code } : {}), ...(details ? { details } : {}) },
    { status },
  );

let sequence = 0;
const newId = (): string =>
  `018f2c1e-0000-7000-8000-${(0xd70000 + (sequence += 1)).toString(16).padStart(12, '0')}`;

/** A lista como o banco guarda: os valores junto (a API devolve só a contagem). */
interface StoredList extends Omit<DetectionList, 'entries'> {
  values: DetectionListEntry[];
}

/** As regras e as listas de um cliente na demonstração. */
export interface DetectionStore {
  rules: DetectionRule[];
  lists: StoredList[];
}

const [ALFA] = DEMO_TENANTS;
const VERAX = 'demo-admin_verax';

/** Ids fixos das listas e das regras da Alfa (os testes abrem por eles). */
export const DEMO_DETECTION_IDS = {
  iocList: '018f2c1e-0000-7000-8000-0000000d7001',
  allowList: '018f2c1e-0000-7000-8000-0000000d7002',
  domainList: '018f2c1e-0000-7000-8000-0000000d7003',
  loginRule: '018f2c1e-0000-7000-8000-0000000d7101',
  checkoutRule: '018f2c1e-0000-7000-8000-0000000d7102',
  scannerRule: '018f2c1e-0000-7000-8000-0000000d7103',
  iocRule: '018f2c1e-0000-7000-8000-0000000d7104',
} as const;

/**
 * As regras da Alfa na demonstração: o limite por rota no login e no checkout, uma regra desligada de ferramentas de
 * varredura e a lista de IOCs de um incidente. Os endereços são os da documentação (RFC 5737 e RFC 3849) e os domínios,
 * `.example` (RFC 2606): de ninguém. As outras empresas começam sem regra.
 */
export function demoDetectionStore(tenantId: string, now: Date = new Date()): DetectionStore {
  if (tenantId !== ALFA?.id) return { rules: [], lists: [] };
  const at = (ms: number) => new Date(now.getTime() - ms).toISOString();
  const audit = (ms: number) => ({
    createdAt: at(ms),
    createdBy: VERAX,
    updatedAt: at(ms),
    updatedBy: VERAX,
  });
  let entry = 0;
  const value = (
    text: string,
    note: string | null,
    ago: number,
    expiresAt: string | null = null,
  ): DetectionListEntry => {
    entry += 1;
    return {
      id: `018f2c1e-0000-7000-8000-0000000d7${String(200 + entry).padStart(3, '0')}`,
      value: text,
      note,
      expiresAt,
      active: expiresAt === null || Date.parse(expiresAt) > now.getTime(),
      createdAt: at(ago),
      createdBy: VERAX,
    };
  };
  const lists: StoredList[] = [
    {
      id: DEMO_DETECTION_IDS.iocList,
      name: 'IOCs do incidente de novembro',
      kind: 'ip_cidr',
      purpose: 'ioc',
      description: 'Endereços do relatório do incidente de credenciais vazadas (dados fictícios).',
      ...audit(9 * DAY),
      values: [
        value('192.0.2.45/32', 'Origem dos logins com senha vazada', 9 * DAY),
        value('198.51.100.0/24', 'Faixa do provedor usado no ataque', 9 * DAY),
        value('203.0.113.77/32', 'Servidor de comando e controle', 8 * DAY),
        value('2001:db8:4a::/48', 'Faixa IPv6 do mesmo provedor', 8 * DAY),
        value('203.0.113.200/32', 'Proxy aberto já desativado', 20 * DAY, at(2 * DAY)),
      ],
    },
    {
      id: DEMO_DETECTION_IDS.allowList,
      name: 'Monitoramento e escritório',
      kind: 'ip_cidr',
      purpose: 'allow',
      description: 'Quem pode bater no login sem contar no limite.',
      ...audit(30 * DAY),
      values: [
        value('192.0.2.0/28', 'Saída do escritório', 30 * DAY),
        value('198.51.100.10/32', 'Monitor de disponibilidade', 30 * DAY),
      ],
    },
    {
      id: DEMO_DETECTION_IDS.domainList,
      name: 'Domínios de phishing da campanha',
      kind: 'domain',
      purpose: 'ioc',
      description: null,
      ...audit(5 * DAY),
      values: [
        value('login-seguro-alfa.example', 'Página falsa de login', 5 * DAY),
        value('pagamento-alfa.example', 'Boleto falso', 5 * DAY),
        value('atualiza-cadastro.example', null, 4 * DAY),
      ],
    },
  ];
  const base = {
    mode: 'alert' as const,
    observeUntil: null,
    observing: false,
    enabled: true,
  };
  const rules: DetectionRule[] = [
    {
      ...base,
      id: DEMO_DETECTION_IDS.loginRule,
      kind: 'route_rate',
      name: 'Força bruta no login',
      spec: {
        specVersion: 1,
        sourceId: null,
        host: null,
        path: '/login',
        methods: ['POST'],
        statusClasses: ['4xx'],
        userAgents: [],
        key: 'client',
        threshold: 20,
        windowMinutes: 5,
        allowListIds: [DEMO_DETECTION_IDS.allowList],
      },
      level: 10,
      mitre: 'T1110.003',
      matchCount: 14,
      lastMatchAt: at(3 * HOUR),
      ...audit(30 * DAY),
    },
    {
      ...base,
      id: DEMO_DETECTION_IDS.checkoutRule,
      kind: 'route_rate',
      name: 'Checkout em excesso',
      spec: {
        specVersion: 1,
        sourceId: null,
        host: 'loja.alfa.example',
        path: '/api/checkout',
        methods: ['POST'],
        statusClasses: [],
        userAgents: ['script'],
        key: 'client',
        threshold: 60,
        windowMinutes: 1,
        allowListIds: [],
      },
      level: 8,
      mitre: 'T1499.003',
      observeUntil: new Date(now.getTime() + 18 * HOUR).toISOString(),
      observing: true,
      matchCount: 2,
      lastMatchAt: at(40 * MINUTE),
      ...audit(6 * HOUR),
    },
    {
      ...base,
      id: DEMO_DETECTION_IDS.scannerRule,
      kind: 'route_rate',
      name: 'Ferramentas de varredura na API',
      spec: {
        specVersion: 1,
        sourceId: null,
        host: null,
        path: '/api/**',
        methods: [],
        statusClasses: [],
        userAgents: ['tool'],
        key: 'user_agent',
        threshold: 50,
        windowMinutes: 10,
        allowListIds: [],
      },
      level: 7,
      mitre: 'T1595.002',
      enabled: false,
      matchCount: 0,
      lastMatchAt: null,
      ...audit(12 * DAY),
    },
    {
      ...base,
      id: DEMO_DETECTION_IDS.iocRule,
      kind: 'ioc_match',
      name: 'Endereços do incidente de novembro',
      spec: { specVersion: 1, listIds: [DEMO_DETECTION_IDS.iocList], albTraffic: true, findings: true },
      level: 12,
      mitre: null,
      matchCount: 5,
      lastMatchAt: at(26 * HOUR),
      ...audit(9 * DAY),
    },
  ];
  return { rules, lists };
}

const toList = ({ values, ...list }: StoredList): DetectionList =>
  detectionListSchema.parse({ ...list, entries: values.length });

/** O estado da observação recalculado agora, como a API faz a cada leitura. */
const fresh = (rule: DetectionRule, now: Date): DetectionRule => ({
  ...rule,
  observing: isDetectionRuleObserving(rule, now),
});

const observeUntilOf = (hours: number, now: Date): string | null =>
  hours === 0 ? null : new Date(now.getTime() + hours * HOUR).toISOString();

type Denied = { error: Response };
type Allowed = { me: Me; tenantId: string; store: DetectionStore };

/**
 * `/v1/detection-rules` e `/v1/detection-lists` na demonstração, com o contrato da API (`detection-rules.controller.ts`):
 * ler é dos administradores (`canReadDetectionRules`), cadastrar do administrador do cliente e da equipe da Verax
 * (`cloud_accounts:write` e `canWriteDetectionRules`, com CSRF), sempre no cliente da sessão. O que se cadastra fica em
 * memória até recarregar a página.
 */
export function createDetectionRulesHandlers(
  state: MockState,
  stores: Map<string, DetectionStore> = new Map(),
) {
  const storeOf = (tenantId: string): DetectionStore => {
    let store = stores.get(tenantId);
    if (store === undefined) {
      store = demoDetectionStore(tenantId);
      stores.set(tenantId, store);
    }
    return store;
  };
  const access = (permission: Permission, request: Request): Denied | Allowed => {
    const me = state.me;
    if (!me) return { error: problem(401, 'Não autenticado') };
    if (!me.permissions.includes(permission)) return { error: problem(403, 'Sem permissão') };
    if (request.method === 'GET' && !canReadDetectionRules(me.role)) {
      return { error: problem(403, 'Sem permissão') };
    }
    if (request.method !== 'GET' && !canWriteDetectionRules(me.role)) {
      return { error: problem(403, 'Sem permissão') };
    }
    if (request.method !== 'GET' && request.headers.get('X-CSRF-Token') === null) {
      return { error: problem(403, 'CSRF', 'CSRF_INVALID') };
    }
    const tenantId = me.scopeTenantId;
    if (!tenantId) return { error: problem(400, 'Escolha um cliente', 'TENANT_REQUIRED') };
    return { me, tenantId, store: storeOf(tenantId) };
  };
  const read = (request: Request) => access('cloud_accounts:read', request);
  const write = (request: Request) => access('cloud_accounts:write', request);
  const body = async (request: Request): Promise<unknown> => request.json().catch(() => undefined);

  /** As listas citadas existem no cliente e são do tipo e da finalidade da regra. */
  const listsValid = (store: DetectionStore, kind: DetectionRule['kind'], spec: DetectionRuleSpec) =>
    detectionSpecLists(kind, spec).every((wanted) =>
      store.lists.some((list) => list.id === wanted.id && detectionListFits(wanted, list)),
    );
  const LIST_INVALID = () =>
    problem(
      400,
      'A regra cita uma lista que não existe ou que não é do tipo certo (endereços, com a finalidade da regra).',
      'DETECTION_LIST_INVALID',
    );

  return [
    // --- As regras ---
    http.get(url('/v1/detection-rules'), ({ request }) => {
      const check = read(request);
      if ('error' in check) return check.error;
      const now = new Date();
      return HttpResponse.json({
        items: check.store.rules.map((rule) => fresh(rule, now)),
        limit: DETECTION_RULES_LIMIT,
      });
    }),
    http.post(url('/v1/detection-rules'), async ({ request }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const input = detectionRuleCreateSchema.safeParse(await body(request));
      if (!input.success) return problem(400, 'Dados inválidos');
      const { store, me } = check;
      if (store.rules.length >= DETECTION_RULES_LIMIT) {
        return problem(
          409,
          `O limite é de ${DETECTION_RULES_LIMIT} regras por cliente.`,
          'DETECTION_RULE_LIMIT_REACHED',
        );
      }
      if (!listsValid(store, input.data.kind, input.data.spec)) return LIST_INVALID();
      const now = new Date();
      const rule = detectionRuleSchema.parse(
        fresh(
          {
            id: newId(),
            kind: input.data.kind,
            name: input.data.name,
            spec: input.data.spec,
            level: input.data.level,
            mitre: input.data.mitre ?? null,
            mode: input.data.mode ?? 'alert',
            observeUntil: observeUntilOf(input.data.observeHours ?? DETECTION_OBSERVE_DEFAULT_HOURS, now),
            observing: false,
            enabled: input.data.enabled ?? true,
            matchCount: 0,
            lastMatchAt: null,
            createdAt: now.toISOString(),
            createdBy: me.userId,
            updatedAt: now.toISOString(),
            updatedBy: me.userId,
          } as DetectionRule,
          now,
        ),
      );
      store.rules.push(rule);
      return HttpResponse.json(rule, { status: 201 });
    }),
    http.patch(url('/v1/detection-rules/:id'), async ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const input = detectionRuleUpdateSchema.safeParse(await body(request));
      if (!input.success) return problem(400, 'Dados inválidos');
      const { store, me } = check;
      const index = store.rules.findIndex((rule) => rule.id === params['id']);
      const current = store.rules[index];
      if (current === undefined) return problem(404, 'Regra não encontrada');
      const { spec, observeHours, mitre, ...fields } = input.data;
      if (spec !== undefined) {
        if (!DETECTION_RULE_SPEC_SCHEMAS[current.kind].safeParse(spec).success) {
          return problem(400, 'A configuração é de outro tipo de regra.', 'DETECTION_KIND_MISMATCH');
        }
        if (!listsValid(store, current.kind, spec)) return LIST_INVALID();
      }
      const now = new Date();
      const updated = detectionRuleSchema.parse(
        fresh(
          {
            ...current,
            ...Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined)),
            ...(spec !== undefined && { spec }),
            ...(mitre !== undefined && { mitre }),
            ...(observeHours !== undefined && { observeUntil: observeUntilOf(observeHours, now) }),
            updatedAt: now.toISOString(),
            updatedBy: me.userId,
          } as DetectionRule,
          now,
        ),
      );
      store.rules[index] = updated;
      return HttpResponse.json(updated);
    }),
    http.delete(url('/v1/detection-rules/:id'), ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const { store } = check;
      if (!store.rules.some((rule) => rule.id === params['id'])) return problem(404, 'Regra não encontrada');
      store.rules = store.rules.filter((rule) => rule.id !== params['id']);
      return new HttpResponse(null, { status: 204 });
    }),

    // --- A proteção compartilhada da Verax (só leitura: a lista é da Verax) ---
    // Desligada, como está valendo: a Verax só a liga depois da linha nova dos Termos e do DPA (a tela não mostra o
    // quadro). Os testes da tela trocam esta resposta para ver o quadro ligado.
    http.get(url('/v1/shared-intel'), ({ request }) => {
      const check = read(request);
      if ('error' in check) return check.error;
      return HttpResponse.json({
        state: 'off',
        indicators: 0,
        updatedAt: null,
        contributing: false,
      } satisfies SharedIntelStatus);
    }),

    // --- As listas ---
    http.get(url('/v1/detection-lists'), ({ request }) => {
      const check = read(request);
      if ('error' in check) return check.error;
      return HttpResponse.json({ items: check.store.lists.map(toList), limit: DETECTION_LISTS_LIMIT });
    }),
    http.post(url('/v1/detection-lists'), async ({ request }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const input = detectionListCreateSchema.safeParse(await body(request));
      if (!input.success) return problem(400, 'Dados inválidos');
      const { store, me } = check;
      if (store.lists.length >= DETECTION_LISTS_LIMIT) {
        return problem(
          409,
          `O limite é de ${DETECTION_LISTS_LIMIT} listas por cliente.`,
          'DETECTION_LIST_LIMIT_REACHED',
        );
      }
      const now = new Date().toISOString();
      const list: StoredList = {
        id: newId(),
        name: input.data.name,
        kind: input.data.kind,
        purpose: input.data.purpose,
        description: input.data.description ?? null,
        createdAt: now,
        createdBy: me.userId,
        updatedAt: now,
        updatedBy: me.userId,
        values: [],
      };
      store.lists.push(list);
      return HttpResponse.json(toList(list), { status: 201 });
    }),
    http.patch(url('/v1/detection-lists/:id'), async ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const input = detectionListUpdateSchema.safeParse(await body(request));
      if (!input.success) return problem(400, 'Dados inválidos');
      const list = check.store.lists.find((item) => item.id === params['id']);
      if (list === undefined) return problem(404, 'Lista não encontrada');
      if (input.data.name !== undefined) list.name = input.data.name;
      if (input.data.description !== undefined) list.description = input.data.description;
      list.updatedAt = new Date().toISOString();
      list.updatedBy = check.me.userId;
      return HttpResponse.json(toList(list));
    }),
    http.delete(url('/v1/detection-lists/:id'), ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const { store } = check;
      if (!store.lists.some((list) => list.id === params['id'])) return problem(404, 'Lista não encontrada');
      const inUse = store.rules.some((rule) =>
        detectionSpecLists(rule.kind, rule.spec).some((cited) => cited.id === params['id']),
      );
      if (inUse) {
        return problem(
          409,
          'Esta lista é usada por uma regra; tire-a da regra antes.',
          'DETECTION_LIST_IN_USE',
        );
      }
      store.lists = store.lists.filter((list) => list.id !== params['id']);
      return new HttpResponse(null, { status: 204 });
    }),

    // --- Os valores de uma lista ---
    http.get(url('/v1/detection-lists/:id/entries'), ({ request, params }) => {
      const check = read(request);
      if ('error' in check) return check.error;
      const query = detectionListEntriesQuerySchema.safeParse(
        Object.fromEntries(new URL(request.url).searchParams),
      );
      if (!query.success) return problem(400, 'Dados inválidos');
      const list = check.store.lists.find((item) => item.id === params['id']);
      if (list === undefined) return problem(404, 'Lista não encontrada');
      const { page, pageSize } = query.data;
      const now = Date.now();
      // Dos mais novos, como a API.
      const all = [...list.values]
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
        .map((entry) => ({
          ...entry,
          active: entry.expiresAt === null || Date.parse(entry.expiresAt) > now,
        }));
      return HttpResponse.json({
        items: all.slice((page - 1) * pageSize, page * pageSize),
        page,
        pageSize,
        total: all.length,
      });
    }),
    http.post(url('/v1/detection-lists/:id/entries'), async ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const input = detectionListEntriesAddSchema.safeParse(await body(request));
      if (!input.success) return problem(400, 'Dados inválidos');
      const list = check.store.lists.find((item) => item.id === params['id']);
      if (list === undefined) return problem(404, 'Lista não encontrada');
      const now = new Date();
      const values = new Map<string, { note: string | null; expiresAt: string | null }>();
      for (const [index, entry] of input.data.entries.entries()) {
        const value = normalizeDetectionValue(list.kind, entry.value);
        const expiry = entry.expiresAt === undefined ? null : new Date(entry.expiresAt);
        if (value === null || (expiry !== null && !isDetectionEntryExpiryValid(expiry, now))) {
          return problem(
            400,
            value === null
              ? `O valor da posição ${index + 1} não é um valor válido para esta lista.`
              : `A validade da posição ${index + 1} precisa ser no futuro, em até 365 dias.`,
            'DETECTION_ENTRY_INVALID',
            { position: index + 1 },
          );
        }
        if (!values.has(value))
          values.set(value, { note: entry.note ?? null, expiresAt: entry.expiresAt ?? null });
      }
      for (const existing of list.values) values.delete(existing.value);
      if (list.values.length + values.size > DETECTION_LIST_ENTRIES_LIMIT) {
        return problem(
          409,
          `O limite é de ${DETECTION_LIST_ENTRIES_LIMIT} valores por lista.`,
          'DETECTION_ENTRY_LIMIT_REACHED',
        );
      }
      for (const [value, { note, expiresAt }] of values) {
        list.values.push({
          id: newId(),
          value,
          note,
          expiresAt,
          active: true,
          createdAt: now.toISOString(),
          createdBy: check.me.userId,
        });
      }
      list.updatedAt = now.toISOString();
      list.updatedBy = check.me.userId;
      return HttpResponse.json({ added: values.size, duplicates: input.data.entries.length - values.size });
    }),
    http.delete(url('/v1/detection-lists/:id/entries/:entryId'), ({ request, params }) => {
      const check = write(request);
      if ('error' in check) return check.error;
      const list = check.store.lists.find((item) => item.id === params['id']);
      if (list === undefined) return problem(404, 'Lista não encontrada');
      if (!list.values.some((entry) => entry.id === params['entryId'])) {
        return problem(404, 'Valor não encontrado');
      }
      list.values = list.values.filter((entry) => entry.id !== params['entryId']);
      list.updatedAt = new Date().toISOString();
      list.updatedBy = check.me.userId;
      return new HttpResponse(null, { status: 204 });
    }),
  ];
}
