import 'reflect-metadata';
import { randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  OCSF_EXPORT_CONTENT_TYPE,
  OCSF_NEXT_CURSOR_HEADER,
  OCSF_TOTAL_HEADER,
  OCSF_VERSION,
  type OcsfDetectionFinding,
  type OcsfIncidentFinding,
  type OcsfRecord,
  type OcsfVulnerabilityFinding,
  PERIOD_BEYOND_HISTORY_CODE,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import type { Prisma } from '../src/generated/prisma/client.js';
import { createSignedInUser, createTenant } from './support/auth-helpers.js';
import { createApp, TEST_WEB_ORIGIN } from './support/create-app.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ACCOUNT_A = '111111111111';
const ACCOUNT_B = '222222222222';
/** Marca que só existe no que o achado não exporta (o evento bruto, a mudança): não pode aparecer no arquivo. */
const NOT_EXPORTED = 'marca-que-nao-sai-na-exportacao';

type FindingRecord = OcsfDetectionFinding | OcsfVulnerabilityFinding;

/**
 * `GET /v1/export/ocsf` (docs/ARQUITETURA.md, "Exportação em OCSF"): os alertas ou os incidentes do cliente da sessão,
 * em OCSF, um registro por linha (JSON Lines), paginados por cursor. O OCSF é formato de saída (decisão do responsável
 * de 04/12/2026): a conversão é a de `@verax/shared`, conferida contra o esquema oficial nos testes de lá; aqui, o que
 * a rota lê do banco, a paginação, a permissão, o histórico do plano e o isolamento entre clientes.
 */
describe('exportação em OCSF (GET /v1/export/ocsf)', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let tenantA: string;
  let tenantB: string;
  let cookieA: string;
  let cookieB: string;
  /** A pessoa de A, que confirma os incidentes (`createdById`). */
  let userA: string;

  const get = (cookie: string, query: string) =>
    request(app.getHttpServer()).get(`/v1/export/ocsf?${query}`).set('Cookie', cookie);

  /** As linhas da resposta, cada uma um registro OCSF (os alertas, a não ser que diga). */
  const recordsOf = <R extends OcsfRecord = FindingRecord>(text: string): R[] =>
    text
      .split('\n')
      .filter((line) => line !== '')
      .map((line) => JSON.parse(line) as R);

  /** Um header da resposta, se veio. */
  const headerOf = (response: request.Response, name: string): string | undefined =>
    (response.headers as Record<string, string | undefined>)[name.toLowerCase()];

  /** Todas as páginas dos alertas, seguindo o cursor. */
  async function exportAll(
    cookie: string,
    query: string,
  ): Promise<{ records: FindingRecord[]; pages: number }> {
    const records: FindingRecord[] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const response = await get(cookie, `${query}${cursor === undefined ? '' : `&cursor=${cursor}`}`).expect(
        200,
      );
      pages += 1;
      records.push(...recordsOf(response.text));
      cursor = headerOf(response, OCSF_NEXT_CURSOR_HEADER);
    } while (cursor !== undefined && pages < 20);
    return { records, pages };
  }

  async function insertFinding(
    tenantId: string,
    overrides: Partial<Prisma.FindingUncheckedCreateInput> = {},
  ): Promise<string> {
    const { id } = await prisma.finding.create({
      data: {
        tenantId,
        accountId: ACCOUNT_A,
        source: 'wazuh',
        sourceEventId: `wazuh/${ACCOUNT_A}/cloudtrail:${randomUUID()}:80202`,
        rawEventId: `1793527200.${randomUUID().slice(0, 6)}`,
        logSource: 'cloudtrail',
        occurredAt: new Date(Date.now() - HOUR),
        severity: 'high',
        ruleId: '80202',
        ruleLevel: 10,
        title: 'AWS CloudTrail: trilha desligada',
        eventName: 'StopLogging',
        region: 'sa-east-1',
        resource: `arn:aws:cloudtrail:sa-east-1:${ACCOUNT_A}:trail/principal`,
        actorUser: 'operador-teste',
        actorType: 'IAMUser',
        accessKeyId: 'DEMOKEYEXPORT0000001',
        sourceIp: '203.0.113.10',
        mitreTactics: ['Defense Evasion'],
        mitreTechniques: ['T1562.008'],
        // O que não sai: a mudança registrada e os motivos da severidade.
        change: { note: NOT_EXPORTED },
        severityReasons: [{ reason: NOT_EXPORTED }],
        ...overrides,
      },
      select: { id: true },
    });
    return id;
  }

  beforeAll(async () => {
    // O Essencial guarda 90 dias: o intervalo que começa antes disso é recusado.
    app = await createApp({ plan: { PLAN: 'essencial' } });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente Demo A');
    tenantB = await createTenant(app, 'Cliente Demo B');
    const signedA = await createSignedInUser(app, { role: 'leitura', tenantId: tenantA });
    cookieA = signedA.cookie;
    userA = signedA.id;
    cookieB = (await createSignedInUser(app, { role: 'leitura', tenantId: tenantB })).cookie;
  }, 60_000);

  afterAll(async () => {
    await app.close();
  });

  it('o alerta sai como Detection Finding em JSON Lines, só com o que o achado guarda', async () => {
    const id = await insertFinding(tenantA, { status: 'legitimate', closeReason: 'expected' });
    const response = await get(cookieA, 'type=findings').expect(200);
    expect(response.headers['content-type']).toBe(`${OCSF_EXPORT_CONTENT_TYPE}; charset=utf-8`);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.text.endsWith('\n')).toBe(true);
    const record = recordsOf<OcsfDetectionFinding>(response.text).find(
      (item) => item.finding_info.uid === id,
    );
    expect(record).toMatchObject({
      class_uid: 2004,
      category_uid: 2,
      activity_id: 3,
      type_uid: 200403,
      severity_id: 4,
      status_id: 3,
      status_code: 'legitimate/expected',
      is_alert: false,
      metadata: { version: OCSF_VERSION, product: { name: 'Verax Control' }, tenant_uid: tenantA },
      cloud: { provider: 'AWS', account: { uid: ACCOUNT_A }, region: 'sa-east-1' },
      finding_info: {
        uid: id,
        analytic: { type_id: 1, uid: '80202' },
        // O link do item no painel do cliente.
        src_url: `${TEST_WEB_ORIGIN}/?alerta=${id}`,
      },
      evidences: [
        {
          api: { operation: 'StopLogging' },
          actor: { user: { name: 'operador-teste', credential_uid: 'DEMOKEYEXPORT0000001' } },
          src_endpoint: { ip: '203.0.113.10' },
        },
      ],
    });
    expect(record?.finding_info.attacks).toContainEqual({
      technique: { uid: 'T1562' },
      sub_technique: { uid: 'T1562.008' },
    });
    // Nada do evento bruto nem do que o achado não exporta.
    expect(response.text).not.toContain(NOT_EXPORTED);
    expect(response.text).not.toMatch(/"raw_data"|"rawEvent/);
  });

  it('a vulnerabilidade do Inspector sai como Vulnerability Finding, com a CVE', async () => {
    const id = await insertFinding(tenantA, {
      source: 'aws',
      sourceEventId: `arn:aws:inspector2:sa-east-1:${ACCOUNT_A}:finding/${randomUUID()}`,
      logSource: 'inspector',
      ruleId: '990511',
      title: 'Vulnerabilidade em pacote: CVE-2026-0001 - openssl',
      eventName: 'CVE-2026-0001',
      severity: 'critical',
      actorUser: null,
      actorType: null,
      accessKeyId: null,
      sourceIp: null,
      mitreTactics: [],
      mitreTechniques: [],
    });
    const { records } = await exportAll(cookieA, 'type=findings');
    const record = records.find((item) => item.finding_info.uid === id) as OcsfVulnerabilityFinding;
    expect(record).toMatchObject({
      class_uid: 2002,
      type_uid: 200201,
      severity_id: 5,
      status_id: 1,
      vulnerabilities: [{ cve: { uid: 'CVE-2026-0001' } }],
    });
  });

  it('o incidente sai como Incident Finding, com os alertas dele', async () => {
    const lastSeenAt = new Date(Date.now() - 2 * HOUR);
    const incident = await prisma.incident.create({
      data: {
        tenantId: tenantA,
        severity: 'critical',
        status: 'investigating',
        createdById: userA,
        riskScore: 80,
        findingCount: 2,
        firstSeenAt: new Date(lastSeenAt.getTime() - HOUR),
        lastSeenAt,
        keys: ['ip:198.51.100.23', 'user:operador-teste'],
        accounts: [ACCOUNT_A],
        resources: [],
        mitreTactics: ['Credential Access'],
        mitreTechniques: ['T1110'],
      },
      select: { id: true },
    });
    const first = await insertFinding(tenantA, {
      incidentId: incident.id,
      occurredAt: new Date(lastSeenAt.getTime() - HOUR),
    });
    const second = await insertFinding(tenantA, { incidentId: incident.id, occurredAt: lastSeenAt });
    const response = await get(cookieA, 'type=incidents').expect(200);
    const record = recordsOf<OcsfIncidentFinding>(response.text).find(
      (item) => item.unmapped?.['incident_uid'] === incident.id,
    );
    expect(record).toMatchObject({
      class_uid: 2005,
      activity_id: 2,
      severity_id: 5,
      status_id: 2,
      verdict_id: 2,
      assignee_group: { uid: tenantA },
      unmapped: { incident_uid: incident.id, risk_score: 80, finding_count: 2 },
      src_url: `${TEST_WEB_ORIGIN}/?incidente=${incident.id}`,
    });
    // Os alertas do incidente, do mais antigo ao mais recente.
    expect(record?.finding_info_list.map((info) => info.uid)).toEqual([first, second]);
    // O alerta exportado aponta o incidente.
    const { records } = await exportAll(cookieA, 'type=findings');
    expect(records.find((item) => item.finding_info.uid === second)?.unmapped).toEqual({
      incident_uid: incident.id,
    });
  });

  it('o alerta reaberto sai como Update, com a hora depois da do Close já exportado', async () => {
    const id = await insertFinding(tenantA);
    const recordOf = async () =>
      (await exportAll(cookieA, 'type=findings')).records.find((item) => item.finding_info.uid === id);
    // Recém-gravado, nunca mudou: Create, com a hora da criação (o Prisma grava `createdAt` e `updatedAt` iguais).
    const fresh = await recordOf();
    expect(fresh).toMatchObject({ activity_id: 1, status_id: 1 });
    expect(fresh?.time).toBe(fresh?.finding_info.created_time);
    await prisma.finding.update({
      where: { id },
      data: { status: 'legitimate', closeReason: 'expected', triagedAt: new Date() },
    });
    const closed = await recordOf();
    expect(closed).toMatchObject({ activity_id: 3, status_id: 3 });
    // A pessoa reabre (de volta a "novo", sem o motivo).
    await prisma.finding.update({ where: { id }, data: { status: 'new', closeReason: null } });
    const reopened = await recordOf();
    expect(reopened).toMatchObject({ activity_id: 2, type_uid: 200402, status_id: 1, is_alert: true });
    expect(reopened?.time).toBeGreaterThan(closed?.time ?? Number.POSITIVE_INFINITY);
  });

  it('o incidente sem quem confirmou sai sem veredito; reaberto, sai como Update', async () => {
    const at = new Date(Date.now() - HOUR);
    const { id } = await prisma.incident.create({
      data: {
        tenantId: tenantA,
        severity: 'high',
        riskScore: 40,
        findingCount: 0,
        firstSeenAt: at,
        lastSeenAt: at,
        keys: ['ip:198.51.100.41'],
        accounts: [ACCOUNT_A],
        resources: [],
        mitreTactics: [],
        mitreTechniques: [],
      },
      select: { id: true },
    });
    const recordOf = async () =>
      recordsOf<OcsfIncidentFinding>((await get(cookieA, 'type=incidents').expect(200)).text).find(
        (item) => item.unmapped?.['incident_uid'] === id,
      );
    const fresh = await recordOf();
    expect(fresh).toMatchObject({ activity_id: 1, status_id: 1 });
    expect(fresh && 'verdict_id' in fresh).toBe(false);
    await prisma.incident.update({ where: { id }, data: { status: 'resolved', resolvedAt: new Date() } });
    const closed = await recordOf();
    expect(closed).toMatchObject({ activity_id: 3, status_id: 4 });
    await prisma.incident.update({ where: { id }, data: { status: 'open', resolvedAt: null } });
    const reopened = await recordOf();
    expect(reopened).toMatchObject({ activity_id: 2, type_uid: 200502, status_id: 1 });
    expect(reopened?.time).toBeGreaterThan(closed?.time ?? Number.POSITIVE_INFINITY);
  });

  it('pagina por cursor, sem pular nem repetir, com o total na primeira página', async () => {
    const tenant = await createTenant(app, 'Cliente Demo (paginação)');
    const cookie = (await createSignedInUser(app, { role: 'analista_cliente', tenantId: tenant })).cookie;
    // Dois no mesmo instante (o ID desempata) e um alerta fora da janela padrão de 30 dias.
    const same = new Date(Date.now() - 3 * HOUR);
    const ids = [
      await insertFinding(tenant, { occurredAt: new Date(Date.now() - 4 * HOUR) }),
      await insertFinding(tenant, { occurredAt: same }),
      await insertFinding(tenant, { occurredAt: same }),
      await insertFinding(tenant, { occurredAt: new Date(Date.now() - HOUR) }),
    ];
    const old = await insertFinding(tenant, { occurredAt: new Date(Date.now() - 40 * DAY) });

    const firstPage = await get(cookie, 'type=findings&limit=2').expect(200);
    expect(headerOf(firstPage, OCSF_TOTAL_HEADER)).toBe('4');
    expect(recordsOf(firstPage.text)).toHaveLength(2);
    const cursor = headerOf(firstPage, OCSF_NEXT_CURSOR_HEADER) ?? '';
    expect(cursor).toMatch(/^[A-Za-z0-9_-]+$/);
    // A página seguinte não repete o total.
    const second = await get(cookie, `type=findings&limit=2&cursor=${cursor}`).expect(200);
    expect(headerOf(second, OCSF_TOTAL_HEADER)).toBeUndefined();

    const { records, pages } = await exportAll(cookie, 'type=findings&limit=2');
    expect(pages).toBe(2);
    const sorted = [...ids.slice(1, 3)].sort();
    expect(records.map((record) => record.finding_info.uid)).toEqual([ids[0], ...sorted, ids[3]]);
    // O intervalo explícito alcança o alerta antigo.
    const from = new Date(Date.now() - 60 * DAY).toISOString();
    const to = new Date().toISOString();
    const all = await exportAll(cookie, `type=findings&from=${from}&to=${to}`);
    expect(all.records.map((record) => record.finding_info.uid)).toContain(old);
    // Alerta novo chegando no meio da exportação entra no fim, sem bagunçar o que já saiu.
    const late = await insertFinding(tenant, { occurredAt: new Date(Date.now() - 30_000) });
    const rest = recordsOf((await get(cookie, `type=findings&limit=2&cursor=${cursor}`).expect(200)).text);
    expect(rest.map((record) => record.finding_info.uid)).toEqual([sorted[1], ids[3]]);
    expect((await exportAll(cookie, 'type=findings')).records.at(-1)?.finding_info.uid).toBe(late);
  });

  it('recusa cursor de outro tipo, cursor inválido, página grande, parâmetro desconhecido e intervalo além do plano', async () => {
    await insertFinding(tenantA);
    await insertFinding(tenantA);
    const page = await get(cookieA, 'type=findings&limit=1').expect(200);
    const cursor = headerOf(page, OCSF_NEXT_CURSOR_HEADER) ?? '';
    expect(cursor).not.toBe('');
    // O cursor dos alertas não serve para os incidentes.
    const wrongType = await get(cookieA, `type=incidents&cursor=${cursor}`).expect(400);
    expect(wrongType.body).toMatchObject({ code: 'INVALID_CURSOR' });
    await get(cookieA, `type=findings&cursor=${Buffer.from('f.1.nao-e-uuid').toString('base64url')}`).expect(
      400,
    );
    await get(cookieA, 'type=findings&cursor=***').expect(400);
    await get(cookieA, 'type=incidents&limit=201').expect(400);
    await get(cookieA, 'type=findings&limit=1001').expect(400);
    await get(cookieA, 'type=alertas').expect(400);
    await get(cookieA, 'tipo=findings').expect(400);
    await get(cookieA, `type=findings&from=${new Date().toISOString()}`).expect(400);
    const from = new Date(Date.now() - 120 * DAY).toISOString();
    const beyond = await get(cookieA, `type=findings&from=${from}&to=${new Date().toISOString()}`).expect(
      400,
    );
    expect(beyond.body).toMatchObject({ code: PERIOD_BEYOND_HISTORY_CODE });
  });

  it('pede sessão', async () => {
    await request(app.getHttpServer()).get('/v1/export/ocsf?type=findings').expect(401);
  });

  it('o cliente B não exporta nada do cliente A (alertas e incidentes), e vê os próprios', async () => {
    const findingA = await insertFinding(tenantA);
    const incidentA = await prisma.incident.create({
      data: {
        tenantId: tenantA,
        severity: 'high',
        riskScore: 50,
        findingCount: 1,
        firstSeenAt: new Date(Date.now() - HOUR),
        lastSeenAt: new Date(Date.now() - HOUR),
        keys: ['ip:198.51.100.40'],
        accounts: [ACCOUNT_A],
        resources: [],
        mitreTactics: [],
        mitreTechniques: [],
      },
      select: { id: true },
    });
    const findingB = await insertFinding(tenantB, {
      accountId: ACCOUNT_B,
      resource: `arn:aws:cloudtrail:sa-east-1:${ACCOUNT_B}:trail/principal`,
    });

    for (const type of ['findings', 'incidents']) {
      const response = await get(cookieB, `type=${type}`).expect(200);
      expect(response.text).not.toContain(findingA);
      expect(response.text).not.toContain(incidentA.id);
      expect(response.text).not.toContain(tenantA);
      expect(response.text).not.toContain(ACCOUNT_A);
    }
    const own = recordsOf((await get(cookieB, 'type=findings').expect(200)).text);
    expect(own.map((record) => record.finding_info.uid)).toEqual([findingB]);
    expect(own[0]?.metadata.tenant_uid).toBe(tenantB);
    // O cursor só leva a posição: o de A, usado por B, continua no cliente de B.
    const cursorA =
      headerOf(await get(cookieA, 'type=findings&limit=1').expect(200), OCSF_NEXT_CURSOR_HEADER) ?? '';
    const viaCursor = await get(cookieB, `type=findings&cursor=${cursorA}`).expect(200);
    expect(viaCursor.text).not.toContain(tenantA);
  });
});
