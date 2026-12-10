import {
  canApproveWafBlock,
  type IpContainment,
  type IpContainmentMatch,
  type WafAccountRead,
  type WafBlockAlert,
  type WafBlockedCount,
  type WafBlockEntry,
  type WafBlockLocation,
  wafBlockCreateSchema,
  wafBlocksQuerySchema,
  type WafBlockGuardResult,
  WAF_BLOCK_GUARDS,
  type WafBlockSettings,
  type WafListSummary,
  type WafVeraxBlock,
  type WafVeraxRule,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { API_URL } from '@/lib/env';
import { DEMO_ACCOUNTS, DEMO_TENANTS } from './fixtures';
import type { demoFindings } from './findings-fixtures';
import type { MockState } from './handlers';

const url = (path: string): string => `${API_URL}${path}`;
const HOUR = 3_600_000;
const problem = (status: number, message: string, code?: string) =>
  HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });

/**
 * Os bloqueios do WAF na demonstração (`GET /v1/waf-blocks`, `/overview` e o selo `GET /v1/findings/:id/containment`),
 * com o mesmo contrato da API. A Alfa tem a Web ACL lida: a liberação do escritório, um bloqueio manual, a lista da
 * automação, a regra de JA4 da automação e uma lista "não bloquear" da CDN. A Beta tem a pilha anterior ao modelo 5
 * (o aviso de atualizar a pilha). Endereços de documentação (RFC 5737).
 */

interface DemoList {
  summary: Omit<WafListSummary, 'entryCount'>;
  entries: { value: string; kind: 'ip' | 'ja4'; hoursAgo: number; removedHoursAgo?: number }[];
  rule: string;
  priority: number;
  action: 'allow' | 'block';
}

const ACL = 'api-loja-acl';

function demoLists(): DemoList[] {
  const base = { description: null, region: 'sa-east-1', scope: 'REGIONAL', protected: false } as const;
  return [
    {
      summary: {
        ...base,
        id: '018f2c1e-0000-7000-8000-00000000f001',
        kind: 'ip_set',
        name: 'Escritorio-Liberado',
        usage: 'allow',
        origin: 'customer_manual',
        usedBy: [`${ACL}/Liberar-Escritorio`],
      },
      entries: [{ value: '203.0.113.10/32', kind: 'ip', hoursAgo: 24 * 40 }],
      rule: 'Liberar-Escritorio',
      priority: 0,
      action: 'allow',
    },
    {
      summary: {
        ...base,
        id: '018f2c1e-0000-7000-8000-00000000f002',
        kind: 'ip_set',
        name: 'Bloqueio-Manual',
        usage: 'block',
        origin: 'customer_manual',
        usedBy: [`${ACL}/Bloquear-Manual`],
      },
      entries: [
        { value: '192.0.2.0/28', kind: 'ip', hoursAgo: 24 * 12 },
        { value: '203.0.113.99/32', kind: 'ip', hoursAgo: 24 * 3 },
      ],
      rule: 'Bloquear-Manual',
      priority: 1,
      action: 'block',
    },
    {
      summary: {
        ...base,
        id: '018f2c1e-0000-7000-8000-00000000f003',
        kind: 'ip_set',
        name: 'Bloqueio-Auto',
        usage: 'block',
        origin: 'customer_automation',
        usedBy: [`${ACL}/Bloquear-Auto`],
      },
      entries: [
        { value: '198.51.100.23/32', kind: 'ip', hoursAgo: 2 },
        { value: '192.0.2.200/32', kind: 'ip', hoursAgo: 5 },
        { value: '198.51.100.77/32', kind: 'ip', hoursAgo: 30, removedHoursAgo: 6 },
      ],
      rule: 'Bloquear-Auto',
      priority: 5,
      action: 'block',
    },
    {
      summary: {
        ...base,
        id: '018f2c1e-0000-7000-8000-00000000f004',
        kind: 'fingerprint_rule',
        name: 'Bloquear-JA4-Auto',
        usage: 'block',
        origin: 'customer_automation',
        usedBy: [`${ACL}/Bloquear-JA4-Auto`],
      },
      entries: [{ value: 't13d1516h2_8daaf6152771_b186095e22b6', kind: 'ja4', hoursAgo: 20 }],
      rule: 'Bloquear-JA4-Auto',
      priority: 6,
      action: 'block',
    },
    {
      summary: {
        ...base,
        id: '018f2c1e-0000-7000-8000-00000000f005',
        kind: 'ip_set',
        name: 'Origens-CDN',
        description: 'Origens da CDN. Do not auto-block.',
        protected: true,
        usage: 'allow',
        origin: 'customer_manual',
        usedBy: [`${ACL}/Limite-Por-IP`],
      },
      entries: [{ value: '198.51.100.200/32', kind: 'ip', hoursAgo: 24 * 60 }],
      rule: 'Limite-Por-IP',
      priority: 8,
      action: 'block',
    },
  ];
}

/**
 * O motivo de cada valor na demonstração (fictício): o lugar e a rede (ASNs de documentação, RFC 5398) e as barradas
 * pelo log do WAF nos últimos 7 dias. O último alerta sai dos alertas da demonstração com o mesmo IP.
 */
const DEMO_MOTIVES: Readonly<
  Record<string, { location: WafBlockLocation | null; blocked: Omit<WafBlockedCount, 'since'> | null }>
> = {
  '203.0.113.99/32': {
    location: {
      country: 'BR',
      state: 'São Paulo',
      city: 'Campinas',
      asn: 64500,
      org: 'Provedor Demo Residencial',
      network: 'residential',
    },
    blocked: {
      requests: 1240,
      lastAt: new Date(Date.now() - 3 * HOUR).toISOString(),
      complete: true,
      rules: [{ rule: 'Bloquear-Manual', requests: 1240 }],
    },
  },
  '198.51.100.23/32': {
    location: {
      country: 'US',
      state: 'Virginia',
      city: 'Ashburn',
      asn: 64501,
      org: 'Nuvem Demo',
      network: 'hosting',
    },
    blocked: {
      requests: 18320,
      lastAt: new Date(Date.now() - 0.5 * HOUR).toISOString(),
      complete: false,
      rules: [
        { rule: 'Bloquear-Auto', requests: 18000 },
        { rule: 'AWS-Common', requests: 320 },
      ],
    },
  },
  '192.0.2.200/32': {
    location: {
      country: 'DE',
      state: 'Hesse',
      city: 'Frankfurt am Main',
      asn: 64502,
      org: 'Hospedagem Demo',
      network: 'hosting',
    },
    blocked: { requests: 0, lastAt: null, complete: true, rules: [] },
  },
  '192.0.2.0/28': {
    location: null,
    blocked: {
      requests: 75,
      lastAt: new Date(Date.now() - 30 * HOUR).toISOString(),
      complete: true,
      rules: [{ rule: 'Bloquear-Manual', requests: 75 }],
    },
  },
};

function ipv4(text: string): number | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!/^\d{1,3}$/.test(part) || octet > 255) return null;
    value = value * 256 + octet;
  }
  return value;
}

function contains(cidr: string, ip: string): boolean {
  const [network = '', prefixText = '32'] = cidr.split('/');
  const base = ipv4(network);
  const address = ipv4(ip);
  if (base === null || address === null) return false;
  const size = 2 ** (32 - Number(prefixText));
  return address >= base && address < base + size;
}

export function createWafBlocksHandlers(state: MockState, findings: ReturnType<typeof demoFindings>) {
  const alfa = DEMO_TENANTS[0]?.id ?? '';
  const scoped = () => {
    if (!state.me) return { error: problem(401, 'Sessão expirada') } as const;
    if (!state.me.permissions.includes('findings:read'))
      return { error: problem(403, 'Acesso negado') } as const;
    const tenantId = state.me.scopeTenantId;
    if (!tenantId) return { error: problem(400, 'Escolha um cliente', 'TENANT_REQUIRED') } as const;
    return { tenantId } as const;
  };
  const at = (hoursAgo: number) => new Date(Date.now() - hoursAgo * HOUR).toISOString();
  const listsOf = (tenantId: string) => (tenantId === alfa ? demoLists() : []);
  /** O alerta mais recente do cliente com o endereço como origem (só o endereço único). */
  const lastAlertOf = (tenantId: string, value: string): WafBlockAlert | null => {
    if (!value.endsWith('/32')) return null;
    const ip = value.slice(0, -3);
    const finding = (findings.get(tenantId) ?? []).find((candidate) => candidate.actor.ip === ip);
    return finding === undefined
      ? null
      : {
          findingId: finding.id,
          ruleId: finding.ruleId,
          title: finding.title,
          occurredAt: finding.occurredAt,
        };
  };
  /** O lugar, o último alerta e as barradas do valor (só nas listas de bloqueio da demonstração). */
  const motiveOf = (
    tenantId: string,
    value: string,
  ): Pick<WafBlockEntry, 'blockedRequests' | 'location' | 'lastAlert' | 'blocked'> => {
    const motive = DEMO_MOTIVES[value];
    const counted = motive?.blocked ?? null;
    const blocked: WafBlockedCount | null =
      counted === null ? null : { ...counted, since: new Date(Date.now() - 7 * 24 * HOUR).toISOString() };
    return {
      blockedRequests: blocked?.requests ?? null,
      location: motive?.location ?? null,
      lastAlert: lastAlertOf(tenantId, value),
      blocked,
    };
  };
  const blockingLists = (tenantId: string) =>
    listsOf(tenantId).filter((list) => list.summary.usage === 'block');
  /** As entradas da Verax e o interruptor de cada cliente, na memória da demonstração. */
  const verax = new Map<string, WafVeraxBlock[]>();
  // A demonstração mostra o recurso ligado na Alfa (no produto, ele nasce desligado no nó e no cliente).
  const tenantEnabled = new Map<string, boolean>([[alfa, true]]);
  const BLOCK_ARNS = {
    IPV4: `arn:aws:wafv2:sa-east-1:${DEMO_ACCOUNTS.alfaProducao}:regional/ipset/verax-bloqueio-v4/dddddddd-0000-4000-8000-000000000001`,
    IPV6: `arn:aws:wafv2:sa-east-1:${DEMO_ACCOUNTS.alfaProducao}:regional/ipset/verax-bloqueio-v6/dddddddd-0000-4000-8000-000000000002`,
  };
  const VERAX_RULE: WafVeraxRule = {
    webAclName: ACL,
    region: 'sa-east-1',
    scope: 'REGIONAL',
    ruleName: 'Verax-Bloqueio',
    priority: 2,
    action: 'count',
    mode: 'block',
    step: 'count',
    allowRulesAfter: [],
    broadAllowsBefore: [],
  };
  const settingsOf = (tenantId: string): WafBlockSettings => ({
    nodeEnabled: true,
    tenantEnabled: tenantEnabled.get(tenantId) === true,
    canChange: canApproveWafBlock(state.me?.role ?? 'leitura'),
    maxEntries: 500,
    accounts:
      tenantId === alfa
        ? [
            {
              accountId: DEMO_ACCOUNTS.alfaProducao,
              blocker: 'ready',
              region: 'sa-east-1',
              scope: 'REGIONAL',
              blockSetArns: BLOCK_ARNS,
              rules: [VERAX_RULE],
              suggestedPriority: 2,
              checkedAt: at(0.2),
            },
          ]
        : [],
  });

  return [
    http.get(url('/v1/waf-blocks/overview'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const alfaAccount: WafAccountRead = {
        accountId: DEMO_ACCOUNTS.alfaProducao,
        state: 'ok',
        readAt: at(0.1),
        deniedAction: null,
        webAcls: [
          {
            name: ACL,
            region: 'sa-east-1',
            scope: 'REGIONAL',
            defaultAction: 'allow',
            readAt: at(0.1),
            rules: demoLists().map((list) => ({
              name: list.rule,
              priority: list.priority,
              action: list.action,
              ipSets:
                list.summary.kind === 'ip_set'
                  ? [{ name: list.summary.name, negated: list.rule === 'Limite-Por-IP' }]
                  : [],
              fingerprints: list.summary.kind === 'fingerprint_rule' ? list.entries.length : 0,
              rateBased: list.rule === 'Limite-Por-IP',
              ruleGroup: false,
            })),
          },
        ],
      };
      const accounts: WafAccountRead[] =
        scope.tenantId === alfa
          ? [alfaAccount]
          : [
              {
                accountId: DEMO_ACCOUNTS.beta,
                state: 'permission_missing',
                readAt: null,
                deniedAction: 'wafv2:GetWebACL',
                webAcls: [],
              },
            ];
      return HttpResponse.json({
        accounts,
        lists: listsOf(scope.tenantId).map((list) => ({
          ...list.summary,
          entryCount: list.entries.filter((entry) => entry.removedHoursAgo === undefined).length,
          accountId: DEMO_ACCOUNTS.alfaProducao,
        })),
      });
    }),

    http.get(url('/v1/waf-blocks'), ({ request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const parsed = wafBlocksQuerySchema.safeParse(Object.fromEntries(new URL(request.url).searchParams));
      if (!parsed.success) return problem(400, 'Filtro inválido');
      const query = parsed.data;
      const items: WafBlockEntry[] = listsOf(scope.tenantId)
        .filter((list) => list.summary.usage === query.usage)
        .filter((list) => query.origin === undefined || list.summary.origin === query.origin)
        .filter((list) => query.listId === undefined || list.summary.id === query.listId)
        .flatMap((list) =>
          list.entries.map((entry, index) => ({
            // Um id por lista e valor: o fim do id da lista (f001...) e a posição do valor.
            id: `018f2c1e-0000-7000-8000-0000${list.summary.id.slice(-4)}${String(index).padStart(4, '0')}`,
            kind: entry.kind,
            value: entry.value,
            listId: list.summary.id,
            listName: list.summary.name,
            listKind: list.summary.kind,
            usage: list.summary.usage,
            origin: list.summary.origin,
            accountId: DEMO_ACCOUNTS.alfaProducao,
            region: list.summary.region,
            usedBy: list.summary.usedBy,
            since: at(entry.hoursAgo),
            removedAt: entry.removedHoursAgo === undefined ? null : at(entry.removedHoursAgo),
            ...motiveOf(scope.tenantId, entry.value),
          })),
        )
        .filter((item) => (query.state === 'active' ? item.removedAt === null : item.removedAt !== null))
        .filter((item) => query.kind === undefined || item.kind === query.kind)
        .filter((item) => query.q === undefined || item.value.startsWith(query.q.toLowerCase()))
        .sort((a, b) => b.since.localeCompare(a.since));
      const start = (query.page - 1) * query.pageSize;
      return HttpResponse.json({
        items: items.slice(start, start + query.pageSize),
        page: query.page,
        pageSize: query.pageSize,
        total: items.length,
      });
    }),

    http.get(url('/v1/findings/:id/containment'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const finding = (findings.get(scope.tenantId) ?? []).find((candidate) => candidate.id === params['id']);
      if (finding === undefined) return problem(404, 'Alerta não encontrado');
      const ip = finding.actor.ip;
      const blocked: IpContainmentMatch[] = [];
      const allowed: IpContainmentMatch[] = [];
      for (const list of listsOf(scope.tenantId)) {
        for (const entry of list.entries) {
          if (
            ip === null ||
            entry.kind !== 'ip' ||
            entry.removedHoursAgo !== undefined ||
            !contains(entry.value, ip)
          ) {
            continue;
          }
          const match: IpContainmentMatch = {
            listName: list.summary.name,
            listKind: list.summary.kind,
            usage: list.summary.usage,
            origin: list.summary.origin,
            value: entry.value,
            since: at(entry.hoursAgo),
            webAclName: ACL,
            ruleName: list.rule,
            priority: list.priority,
            shadowedBy: null,
          };
          if (list.summary.usage === 'block') blocked.push(match);
          else allowed.push(match);
        }
      }
      const body: IpContainment = {
        ip,
        contained: blocked.length > 0,
        blocked,
        allowed,
        readAt: scope.tenantId === alfa ? at(0.1) : null,
      };
      return HttpResponse.json(body);
    }),

    // O bloqueio com aprovação (degraus 1 e 2), como na API: a prévia, a aprovação e se o servidor tem o recurso ligado.
    http.get(url('/v1/findings/:id/waf-block'), ({ params }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      const finding = (findings.get(scope.tenantId) ?? []).find((candidate) => candidate.id === params['id']);
      if (finding === undefined) return problem(404, 'Alerta não encontrado');
      const ip = finding.actor.ip;
      const customer =
        ip === null
          ? undefined
          : blockingLists(scope.tenantId).find((list) =>
              list.entries.some((entry) => contains(entry.value, ip)),
            );
      const open = verax
        .get(scope.tenantId)
        ?.find((block) => block.ip === ip && (block.state === 'active' || block.state === 'pending'));
      const enabled = tenantEnabled.get(scope.tenantId) === true;
      const guards: WafBlockGuardResult[] = WAF_BLOCK_GUARDS.map((guard) => ({
        guard,
        ok: guard !== 'tenant_enabled' || enabled,
        detail: guard === 'tenant_enabled' && !enabled ? 'desligado para este cliente' : null,
      }));
      return HttpResponse.json({
        ip,
        available: ip !== null && scope.tenantId === alfa,
        canApprove: canApproveWafBlock(state.me?.role ?? 'leitura'),
        allowed: enabled && customer === undefined && open === undefined,
        alreadyBlockedBy:
          customer === undefined
            ? null
            : { listName: customer.summary.name, since: at(customer.entries[0]?.hoursAgo ?? 1) },
        veraxBlockId: open?.id ?? null,
        guards,
        shared: { suspected: false, reasons: [] },
        durationMinutes: 15,
        previousBlocks: 0,
        rules: [VERAX_RULE],
      });
    }),

    http.post(url('/v1/findings/:id/waf-block'), async ({ params, request }) => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      if (!canApproveWafBlock(state.me?.role ?? 'leitura'))
        return problem(403, 'Só o administrador aprova um bloqueio');
      const parsed = wafBlockCreateSchema.safeParse(await request.json().catch(() => ({})));
      if (!parsed.success) return problem(400, 'Pedido inválido');
      const finding = (findings.get(scope.tenantId) ?? []).find((candidate) => candidate.id === params['id']);
      if (finding?.actor.ip == null) return problem(404, 'Alerta não encontrado');
      if (tenantEnabled.get(scope.tenantId) !== true)
        return problem(422, 'O bloqueio não passou nas travas', 'WAF_GUARDS_FAILED');
      const list = verax.get(scope.tenantId) ?? [];
      const now = Date.now();
      const block: WafVeraxBlock = {
        id: `018f2c1e-0000-7000-8000-0000000b${String(list.length + 1).padStart(4, '0')}`,
        ip: finding.actor.ip,
        mode: 'block',
        state: 'active',
        accountId: DEMO_ACCOUNTS.alfaProducao,
        findingId: finding.id,
        ruleId: finding.ruleId,
        approvedBy: state.me?.userId ?? null,
        approvedAt: new Date(now).toISOString(),
        durationMinutes: 15,
        expiresAt: new Date(now + 15 * 60_000).toISOString(),
        appliedAt: new Date(now).toISOString(),
        removedAt: null,
        removalReason: null,
        lastError: null,
        automatic: false,
        sharedConfirmed: false,
      };
      verax.set(scope.tenantId, [block, ...list]);
      return HttpResponse.json(block, { status: 201 });
    }),

    http.get(url('/v1/waf-blocks/settings'), () => {
      const scope = scoped();
      if ('error' in scope) return scope.error;
      return HttpResponse.json(settingsOf(scope.tenantId));
    }),
  ];
}
