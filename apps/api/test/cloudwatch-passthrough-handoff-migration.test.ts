import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AWS_LOG_GROUP_CATEGORY_WEIGHT, type AwsLogGroupCategory } from '@verax/shared';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createOwnDatabase, type OwnDatabase } from './support/own-database.js';

/**
 * A migration da passagem dos grupos de logs pesados ao leitor do worker (`20261209160000_cloudwatch_passthrough_handoff`):
 * só dado, uma vez. Num banco só deste arquivo (o UPDATE alcança o banco inteiro), com as linhas no formato de antes, a
 * migration roda de novo por cima e mexe só no grupo pesado ou de ruído que a tarefa `wazuh-config` deixou num estado dela.
 */

const MIGRATION = '20261209160000_cloudwatch_passthrough_handoff';
const migrationsDir = fileURLToPath(new URL('../prisma/migrations', import.meta.url));
const sql = readFileSync(join(migrationsDir, MIGRATION, 'migration.sql'), 'utf8');
const AUTHORIZED = new Date('2026-11-20T15:00:00.000Z');
const SYNCED = new Date('2026-12-04T12:00:00.000Z');

async function insert(client: pg.Client, table: string, row: Record<string, unknown>): Promise<void> {
  const columns = Object.keys(row);
  await client.query(
    `INSERT INTO ${client.escapeIdentifier(table)} (${columns.map((column) => client.escapeIdentifier(column)).join(', ')})
     VALUES (${columns.map((_, index) => `$${index + 1}`).join(', ')})`,
    Object.values(row),
  );
}

describe(`migration ${MIGRATION}`, () => {
  let own: OwnDatabase;
  let client: pg.Client;
  const tenantId = randomUUID();
  const accountId = randomUUID();

  /** Um grupo do CloudWatch Logs autorizado, coletando pelo Wazuh, com a categoria dada (null: sem nenhuma). */
  async function group(
    name: string,
    category: AwsLogGroupCategory | null,
    overrides: Record<string, unknown> = {},
  ): Promise<string> {
    const id = randomUUID();
    await insert(client, 'AwsSource', {
      id,
      tenantId,
      cloudAccountId: accountId,
      kind: 'cloudwatch_log_group',
      region: 'sa-east-1',
      resourceId: name,
      name,
      method: 'cloudwatch',
      availability: 'available',
      permission: 'granted',
      sensitive: true,
      details: JSON.stringify({ logGroup: name, ...(category !== null && { category }) }),
      authorizedAt: AUTHORIZED,
      authorizedBy: 'usuario-de-teste',
      collectFrom: AUTHORIZED,
      state: 'collecting',
      stateCode: null,
      stateSince: AUTHORIZED,
      lastSyncAt: SYNCED,
      lastEventAt: SYNCED,
      lastIngestedAt: SYNCED,
      lagSeconds: 30,
      updatedAt: AUTHORIZED,
      ...overrides,
    });
    return id;
  }

  const rowOf = async (id: string) =>
    (
      await client.query<Record<string, unknown>>(
        `SELECT "state", "stateCode", "lastSyncAt", "lastEventAt", "lagSeconds", "authorizedAt", "authorizedBy",
                "revokedAt", "collectFrom"::text AS "collectFrom"
           FROM "AwsSource" WHERE "id" = $1`,
        [id],
      )
    ).rows[0];
  const auditCount = async () =>
    (await client.query(`SELECT 1 FROM "AuditLog" WHERE "action" = 'cloud_account.aws_source_collection'`))
      .rowCount;

  beforeAll(async () => {
    own = await createOwnDatabase('handoff');
    client = new pg.Client({ connectionString: own.url });
    await client.connect();
    await insert(client, 'Tenant', {
      id: tenantId,
      name: 'Cliente Demo A (grupos de passagem)',
      updatedAt: new Date(),
    });
    await insert(client, 'CloudAccount', {
      id: accountId,
      tenantId,
      provider: 'aws',
      accountId: '111111111111',
      regions: ['sa-east-1'],
      updatedAt: new Date(),
    });
  }, 180_000);

  afterAll(async () => {
    await client?.end();
    await own?.drop();
  });

  it('só dado: um comando, sem mexer no schema; as categorias da lista são as que não são standard', () => {
    const commands = sql
      .split('\n')
      .filter((line) => line.trim().length > 0 && !line.startsWith('--'))
      .join('\n');
    expect(commands).not.toMatch(/\b(CREATE|ALTER|DROP|TRUNCATE)\b/i);
    expect(commands).not.toMatch(/DELETE\s+FROM/i);
    expect(commands.match(/;/g)).toHaveLength(1);
    const categories = Object.keys(AWS_LOG_GROUP_CATEGORY_WEIGHT) as AwsLogGroupCategory[];
    for (const category of categories) {
      const listed = commands.includes(`'${category}'`);
      expect(listed, category).toBe(AWS_LOG_GROUP_CATEGORY_WEIGHT[category] !== 'standard');
    }
  });

  it('o grupo pesado ou de ruído num estado do Wazuh volta a esperar o coletor, com a trilha; o resto fica como está', async () => {
    const waf = await group('aws-waf-logs-loja', 'waf');
    const app = await group('/app/api', 'other', { state: 'stalled', stateCode: 'no_progress' });
    const ecs = await group('/ecs/loja-api', 'containers', {
      state: 'ingestion_error',
      stateCode: 'wazuh_apply_failed',
    });
    const lambda = await group('/aws/lambda/checkout', 'lambda', {
      state: 'configuring',
      stateCode: 'awaiting_apply',
    });
    const metrics = await group('RDSOSMetrics', 'metrics', { state: 'waiting_events' });
    // Ficam: o de banco (do Wazuh), o sem categoria (gravado antes delas, do Wazuh), o revogado, o que perdeu a
    // permissão e o que ainda espera o coletor.
    const kept = [
      await group('/aws/rds/instance/banco/postgresql', 'rds'),
      await group('/aws/eks/loja/cluster', null),
      await group('/app/revogado', 'other', { revokedAt: SYNCED, state: 'revoked' }),
      await group('/app/negado', 'other', {
        state: 'permission_error',
        stateCode: 'logs:DescribeLogStreams',
      }),
      await group('/app/esperando', 'other', { state: 'authorized', stateCode: 'awaiting_collector' }),
    ];
    const before = await Promise.all(kept.map(rowOf));

    await client.query(sql);

    for (const id of [waf, app, ecs, lambda, metrics]) {
      expect(await rowOf(id), id).toMatchObject({
        state: 'authorized',
        stateCode: 'awaiting_collector',
        lastSyncAt: null,
        lagSeconds: null,
        // O que já foi lido fica na linha, e a autorização (quem, quando, a partir de quando) não muda.
        lastEventAt: SYNCED,
        authorizedAt: AUTHORIZED,
        authorizedBy: 'usuario-de-teste',
        revokedAt: null,
        collectFrom: '2026-11-20',
      });
    }
    expect(await Promise.all(kept.map(rowOf))).toEqual(before);

    const { rows } = await client.query<{ after: { sourceId: string } }>(
      `SELECT "tenantId", "actorType", "resourceId", "before", "after" FROM "AuditLog"
        WHERE "action" = 'cloud_account.aws_source_collection'`,
    );
    expect(rows.map((row) => row.after.sourceId).sort()).toEqual([waf, app, ecs, lambda, metrics].sort());
    expect(rows.find((row) => row.after.sourceId === app)).toEqual({
      tenantId,
      actorType: 'system',
      resourceId: accountId,
      before: {
        sourceId: app,
        kind: 'cloudwatch_log_group',
        region: 'sa-east-1',
        state: 'stalled',
        stateCode: 'no_progress',
      },
      after: {
        sourceId: app,
        kind: 'cloudwatch_log_group',
        region: 'sa-east-1',
        state: 'authorized',
        stateCode: 'awaiting_collector',
        reason: 'passthrough_reader',
      },
    });

    // De novo: nada mais a passar, e nenhum registro a mais.
    await client.query(sql);
    expect(await auditCount()).toBe(5);
  });
});
