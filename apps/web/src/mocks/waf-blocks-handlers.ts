import {
  type IpContainment,
  type IpContainmentMatch,
  type WafAccountRead,
  type WafBlockEntry,
  wafBlocksQuerySchema,
  type WafListSummary,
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
            blockedRequests: null,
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
  ];
}
