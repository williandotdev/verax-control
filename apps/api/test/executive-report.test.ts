import 'reflect-metadata';
import { randomInt, randomUUID } from 'node:crypto';
import type { NestExpressApplication } from '@nestjs/platform-express';
import {
  currentPeriodStart,
  executiveReportSchema,
  executiveWindow,
  lastClosedPeriodStart,
  previousPeriodStart,
} from '@verax/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PrismaService } from '../src/common/prisma/prisma.service.js';
import { REPORT_BATCH_SIZE } from '../src/reports/reports.service.js';
import { createSignedInUser, createTenant } from './support/auth-helpers.js';
import { createApp } from './support/create-app.js';

const DAY = 24 * 3_600_000;

describe('relatório executivo (GET /v1/reports/executive)', () => {
  let app: NestExpressApplication;
  let prisma: PrismaService;
  let get: (path: string) => request.Test;
  let tenantA: string;
  let tenantB: string;
  const account = String(randomInt(100_000_000_000, 999_999_999_999));
  // O mês corrente (em andamento) e o anterior: os dois cabem em qualquer histórico de plano (90 dias ou mais).
  const now = new Date();
  const month = currentPeriodStart('month', now);
  const current = executiveWindow('month', month, now);
  const previous = executiveWindow('month', previousPeriodStart('month', month), now);
  const middle = new Date((Date.parse(current.from) + now.getTime()) / 2);
  const inPrevious = new Date(Date.parse(previous.from) + DAY);

  async function insertFinding(tenantId: string, occurredAt: Date, severity: 'critical' | 'high' | 'low') {
    await prisma.finding.create({
      data: {
        tenantId,
        accountId: account,
        source: 'wazuh',
        sourceEventId: randomUUID(),
        logSource: 'cloudtrail',
        occurredAt,
        severity,
        ruleId: '80202',
        ruleLevel: 10,
        title: 'Trilha desligada',
        mitreTactics: ['Defense Evasion'],
        mitreTechniques: ['T1562.008'],
      },
    });
  }

  beforeAll(async () => {
    app = await createApp({ overrideProviders: [{ provide: REPORT_BATCH_SIZE, useValue: 2 }] });
    prisma = app.get(PrismaService);
    tenantA = await createTenant(app, 'Cliente A (relatório executivo)');
    tenantB = await createTenant(app, 'Cliente B (relatório executivo)');
    const reader = await createSignedInUser(app, { role: 'leitura', tenantId: tenantA });
    get = (path: string) => request(app.getHttpServer()).get(path).set('Cookie', reader.cookie);

    await insertFinding(tenantA, middle, 'critical');
    await insertFinding(tenantA, middle, 'high');
    await insertFinding(tenantA, middle, 'low');
    await insertFinding(tenantA, inPrevious, 'high');
    // De outro cliente: não pode contar.
    await insertFinding(tenantB, middle, 'critical');
    await prisma.incident.create({
      data: {
        tenantId: tenantA,
        severity: 'critical',
        status: 'open',
        riskScore: 88,
        findingCount: 2,
        firstSeenAt: middle,
        lastSeenAt: middle,
        createdAt: middle,
        mitreTactics: ['Defense Evasion'],
      },
    });
  });

  afterAll(async () => {
    await app.close();
  });

  it('o mês pedido: os números dele, os do anterior, os incidentes e o MITRE, só do próprio cliente', async () => {
    const response = await get(`/v1/reports/executive?kind=month&start=${month}`).expect(200);
    const report = executiveReportSchema.parse(response.body);
    expect(report.kind).toBe('month');
    expect(report.start).toBe(month);
    expect(report.inProgress).toBe(true);
    expect(report.current.from).toBe(current.from);
    expect(report.current.findings.total).toBe(3);
    expect(report.current.findings.bySeverity).toEqual({ critical: 1, high: 1, medium: 0, low: 1 });
    expect(report.current.incidents.opened).toBe(1);
    expect(report.previous?.findings.total).toBe(1);
    expect(report.incidents).toEqual([
      expect.objectContaining({ severity: 'critical', status: 'open', riskScore: 88, assignee: null }),
    ]);
    expect(report.mitre).toHaveLength(14);
    expect(report.mitre.find((tactic) => tactic.name === 'Defense Evasion')).toMatchObject({
      findings: 3,
      incidents: 1,
    });
  });

  it('sem período, o último mês fechado; a semana, a última semana fechada', async () => {
    const report = executiveReportSchema.parse((await get('/v1/reports/executive').expect(200)).body);
    expect(report.kind).toBe('month');
    expect(report.start).toBe(lastClosedPeriodStart('month', new Date()));
    expect(report.inProgress).toBe(false);
    const week = executiveReportSchema.parse((await get('/v1/reports/executive?kind=week').expect(200)).body);
    expect(week.kind).toBe('week');
    expect(week.start).toBe(lastClosedPeriodStart('week', new Date()));
    expect(week.previous).not.toBeNull();
  });

  it('a semana corrente conta o que começou nela', async () => {
    const start = currentPeriodStart('week', now);
    const report = executiveReportSchema.parse(
      (await get(`/v1/reports/executive?kind=week&start=${start}`).expect(200)).body,
    );
    const from = Date.parse(executiveWindow('week', start, now).from);
    expect(report.current.findings.total).toBe(middle.getTime() >= from ? 3 : 0);
  });

  it('recusa o começo que não é de período, o período que ainda não começou e o parâmetro dos outros relatórios', async () => {
    await get('/v1/reports/executive?kind=month&start=2026-11-02').expect(400);
    await get('/v1/reports/executive?kind=week&start=2026-11-24').expect(400);
    await get('/v1/reports/executive?kind=month&start=2999-01-01').expect(400);
    await get('/v1/reports/executive?period=30d').expect(400);
  });

  it('sem sessão, 401', async () => {
    await request(app.getHttpServer()).get('/v1/reports/executive').expect(401);
  });
});
