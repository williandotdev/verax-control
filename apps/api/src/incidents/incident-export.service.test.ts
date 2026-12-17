import { ForbiddenException, HttpStatus } from '@nestjs/common';
import {
  type FindingDetail,
  type IncidentDetail,
  incidentExportSchema,
  type IncidentHistory,
  type RemediationAction,
} from '@verax/shared';
import { describe, expect, it } from 'vitest';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import type { FindingsService } from '../findings/findings.service.js';
import type { RemediationService } from '../remediation/remediation.service.js';
import { INCIDENT_EXPORT_CONCURRENCY, IncidentExportService } from './incident-export.service.js';
import type { IncidentGuidanceService } from './incident-guidance.service.js';
import type { IncidentHistoryService } from './incident-history.service.js';
import type { IncidentsService } from './incidents.service.js';

const INCIDENT = '018f2c1e-0000-7000-8000-0000000a0001';
const NOW = new Date('2026-12-17T12:00:00.000Z');
const ANA = { id: 'u-ana', name: 'Ana Souza' };

const auth = (role: RequestAuth['role'] = 'leitura'): RequestAuth => ({
  sessionId: 's-1',
  userId: 'u-1',
  email: 'pessoa@exemplo.com.br',
  role,
  tenantId: '0193c2a0-0000-7000-8000-00000000aaaa',
  activeTenantId: null,
  scopeTenantId: '0193c2a0-0000-7000-8000-00000000aaaa',
  mfaEnabled: true,
  mustChangePassword: false,
});

const findingId = (index: number) => `018f2c1e-0000-7000-8000-${String(1000 + index).padStart(12, '0')}`;

const detailOf = (id: string, index: number): FindingDetail => ({
  id,
  accountId: '111111111111',
  occurredAt: new Date(Date.UTC(2026, 11, 15, 9, index)).toISOString(),
  severity: 'high',
  status: 'investigating',
  title: `Alerta ${index}`,
  source: 'cloudtrail',
  eventName: 'CreateAccessKey',
  region: 'sa-east-1',
  resource: null,
  actor: { user: 'deploy-bot', type: 'IAMUser', accessKeyId: null, ip: '203.0.113.10' },
  mitreTactics: ['Persistence'],
  incidentId: INCIDENT,
  commentCount: 0,
  ruleId: '80255',
  ruleLevel: 8,
  mitreTechniques: ['T1098'],
  comments: [],
  rawEvent: { rule: { id: '80255' } },
});

const incidentWith = (count: number): IncidentDetail => ({
  id: INCIDENT,
  severity: 'critical',
  status: 'investigating',
  riskScore: 90,
  findingCount: count,
  firstSeenAt: '2026-12-15T09:00:00.000Z',
  lastSeenAt: '2026-12-15T10:00:00.000Z',
  keys: ['user:deploy-bot'],
  accounts: ['111111111111'],
  resources: [],
  mitreTactics: ['Persistence'],
  assignee: ANA,
  mitreTechniques: ['T1098'],
  createdBy: ANA,
  findings: Array.from({ length: count }, (_, index) => {
    const {
      ruleId: _r,
      ruleLevel: _l,
      mitreTechniques: _t,
      comments: _c,
      rawEvent: _e,
      ...finding
    } = detailOf(findingId(index), index);
    return finding;
  }),
});

const HISTORY: IncidentHistory = { items: [], truncated: false, resolution: null };

const REMEDIATION: RemediationAction = {
  id: '018f2c1e-0000-7000-8000-00000000d001',
  title: 'Trocar a chave do deploy-bot',
  description: '',
  priority: 'high',
  origin: { kind: 'incident', id: INCIDENT, label: 'Atividade suspeita do usuário deploy-bot' },
  assignee: null,
  dueDate: '2026-12-20',
  targetMonth: '2026-12',
  status: 'todo',
  overdue: false,
  completedAt: null,
  createdBy: null,
  createdAt: '2026-12-15T10:00:00.000Z',
  updatedAt: '2026-12-15T10:00:00.000Z',
};

/** O service com dublês das partes: o incidente, o histórico, a orientação, as correções e os alertas. */
function harness(
  options: { count?: number; total?: number; missing?: ReadonlySet<string>; incidentMissing?: boolean } = {},
) {
  const count = options.count ?? 3;
  const calls: { part: string; id: string }[] = [];
  const remediationQueries: unknown[] = [];
  let active = 0;
  let peak = 0;
  const incidents = {
    get: (id: string) => {
      calls.push({ part: 'incident', id });
      return options.incidentMissing
        ? Promise.reject(new ApiError(HttpStatus.NOT_FOUND, 'Incidente não encontrado'))
        : Promise.resolve({ ...incidentWith(count), findingCount: options.total ?? count });
    },
  } as unknown as IncidentsService;
  const history = {
    history: (id: string) => {
      calls.push({ part: 'history', id });
      return Promise.resolve(HISTORY);
    },
  } as unknown as IncidentHistoryService;
  const guidance = {
    list: (ids: string[]) => {
      calls.push({ part: 'guidance', id: ids.join(',') });
      return Promise.resolve({
        items: [
          {
            incidentId: INCIDENT,
            startedAt: '2026-12-15T09:05:00.000Z',
            dueAt: '2026-12-15T13:05:00.000Z',
            doneAt: null,
            note: null,
            by: null,
          },
        ],
      });
    },
  } as unknown as IncidentGuidanceService;
  const remediation = {
    list: (_auth: unknown, query: unknown) => {
      remediationQueries.push(query);
      return Promise.resolve({ items: [REMEDIATION], page: 1, pageSize: 100, total: 3 });
    },
  } as unknown as RemediationService;
  /** Cada parte do alerta conta quantas leituras estão em andamento ao mesmo tempo. */
  const part =
    <T>(name: string, value: (id: string) => T) =>
    async (id: string): Promise<T> => {
      calls.push({ part: name, id });
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, 1));
      active -= 1;
      if (options.missing?.has(id)) throw new ApiError(HttpStatus.NOT_FOUND, 'Alerta não encontrado');
      return value(id);
    };
  const findings = {
    get: part('detail', (id) => detailOf(id, Number(id.slice(-4)) - 1000)),
    evidence: part('evidence', () => ({ evidence: null, samplesPurgedAt: null })),
    change: part('change', () => ({ change: null, previous: null, repeats: { days: 30, count: 1 } })),
    assessment: part('assessment', () => ({
      severity: 'high' as const,
      baseSeverity: 'high' as const,
      reasons: [],
      closeReason: null,
    })),
  } as unknown as FindingsService;
  const service = new IncidentExportService(incidents, history, guidance, remediation, findings);
  return { service, calls, remediationQueries, peak: () => peak };
}

describe('a exportação do incidente', () => {
  it('monta o documento com as partes das telas e cada alerta detalhado, na ordem da linha do tempo', async () => {
    const run = harness();
    const document = await run.service.export(auth(), INCIDENT, NOW);
    expect(incidentExportSchema.parse(document)).toEqual(document);
    expect(document).toMatchObject({
      version: 1,
      generatedAt: NOW.toISOString(),
      incident: { id: INCIDENT },
      history: HISTORY,
      guidance: { incidentId: INCIDENT },
      remediations: { items: [REMEDIATION], total: 3 },
      omittedFindings: 0,
    });
    expect(document.findings.map((finding) => finding.detail.id)).toEqual([0, 1, 2].map(findingId));
    expect(document.findings[0]).toEqual({
      detail: detailOf(findingId(0), 0),
      evidence: { evidence: null, samplesPurgedAt: null },
      change: { change: null, previous: null, repeats: { days: 30, count: 1 } },
      assessment: { severity: 'high', baseSeverity: 'high', reasons: [], closeReason: null },
    });
    // As correções são só as do incidente, uma página do maior tamanho.
    expect(run.remediationQueries).toEqual([
      { page: 1, pageSize: 100, originKind: 'incident', originId: INCIDENT },
    ]);
    // O incidente primeiro (o 404 dele para tudo); cada alerta com as quatro partes.
    expect(run.calls[0]).toEqual({ part: 'incident', id: INCIDENT });
    for (const id of [0, 1, 2].map(findingId)) {
      expect(run.calls.filter((call) => call.id === id).map((call) => call.part)).toEqual([
        'detail',
        'evidence',
        'change',
        'assessment',
      ]);
    }
  });

  it(`detalha no máximo ${INCIDENT_EXPORT_CONCURRENCY} alertas ao mesmo tempo`, async () => {
    const run = harness({ count: 40 });
    const document = await run.service.export(auth(), INCIDENT, NOW);
    expect(document.findings).toHaveLength(40);
    expect(run.peak()).toBe(INCIDENT_EXPORT_CONCURRENCY);
  });

  it('o alerta que saiu do banco no meio fica de fora; o resto sai inteiro', async () => {
    const run = harness({ missing: new Set([findingId(1)]) });
    const document = await run.service.export(auth(), INCIDENT, NOW);
    expect(document.findings.map((finding) => finding.detail.id)).toEqual([findingId(0), findingId(2)]);
    expect(document.omittedFindings).toBe(1);
    expect(incidentExportSchema.safeParse(document).success).toBe(true);
  });

  it('o incidente maior que a linha do tempo diz quantos alertas, os mais antigos, ficaram de fora', async () => {
    const run = harness({ count: 3, total: 720 });
    const document = await run.service.export(auth(), INCIDENT, NOW);
    expect(document.findings).toHaveLength(3);
    expect(document.omittedFindings).toBe(717);
    expect(incidentExportSchema.safeParse(document).success).toBe(true);
  });

  it('o incidente que não existe, ou de outro cliente, dá 404 sem ler mais nada', async () => {
    const run = harness({ incidentMissing: true });
    const error: unknown = await run.service.export(auth(), INCIDENT, NOW).catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).getStatus()).toBe(HttpStatus.NOT_FOUND);
    expect(run.calls.map((call) => call.part)).toEqual(['incident']);
  });

  it('outro erro de um alerta não é escondido', async () => {
    const run = harness();
    const broken = run.service as unknown as { findings: { evidence: () => Promise<never> } };
    broken.findings.evidence = () => Promise.reject(new Error('banco fora'));
    await expect(run.service.export(auth(), INCIDENT, NOW)).rejects.toThrow('banco fora');
  });

  it('todos os papéis do cliente exportam; sem a leitura dos alertas, 403', async () => {
    for (const role of ['admin_cliente', 'analista_cliente', 'leitura', 'admin_verax'] as const) {
      await expect(harness().service.export(auth(role), INCIDENT, NOW)).resolves.toMatchObject({
        incident: { id: INCIDENT },
      });
    }
    const outsider = { ...auth(), role: 'desconhecido' } as unknown as RequestAuth;
    const run = harness();
    await expect(run.service.export(outsider, INCIDENT, NOW)).rejects.toBeInstanceOf(ForbiddenException);
    expect(run.calls).toEqual([]);
  });
});
