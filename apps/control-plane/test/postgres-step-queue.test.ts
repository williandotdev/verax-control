import { generateKeyPairSync } from 'node:crypto';
import { PinoLogger } from 'nestjs-pino';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../src/common/config/config.module.js';
import { loadConfig } from '../src/common/config/load-config.js';
import { INTERNAL_IDENTITIES, internalVerifierFor } from '../src/internal/internal-token.js';
import {
  ensureStepQueueSchema,
  PostgresStepQueue,
  SCHEDULE_TABLE,
  STEP_TASKS_TABLE,
} from '../src/queue/postgres-step-queue.js';
import { backoffSeconds, MAX_ATTEMPTS, StepTaskDispatcher } from '../src/queue/step-dispatcher.js';
import { FakeClock } from './support/fake-clock.js';

/**
 * A fila de passos e o relógio fora da GCP (`CP_PLATFORM=aws`) contra um PostgreSQL real (`TEST_DATABASE_URL`, num
 * schema só deste arquivo). Sem a variável, pulados na máquina de desenvolvimento, nunca no CI.
 */
const url = process.env['TEST_DATABASE_URL'];
if (url === undefined && process.env['CI']) {
  throw new Error('TEST_DATABASE_URL não definida no CI: o job de testes sobe o Postgres de serviço');
}

const SCHEMA = 'cp_step_queue_test';
const WORKER_URL = 'http://cp-worker:8080';
const TENANT = '01JC0000000000000000000000';
const RUN = '01JC0000000000000000000001';

function der(key: ReturnType<typeof generateKeyPairSync>['privateKey'], type: 'pkcs8' | 'spki'): string {
  return key.export({ format: 'der', type }).toString('base64');
}

const workerKeys = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');

const config: AppConfig = loadConfig(
  {
    ROLE: 'worker',
    NODE_ENV: 'test',
    CP_PLATFORM: 'aws',
    DATABASE_URL: 'postgresql://cp:senha-de-teste@postgres:5432/cp',
    WORKER_URL,
    INTERNAL_TOKEN_PRIVATE_KEY: der(workerKeys.privateKey, 'pkcs8'),
    INTERNAL_PUBLIC_KEY_PUBLIC: der(other.publicKey, 'spki'),
    INTERNAL_PUBLIC_KEY_ADMIN: der(other.publicKey, 'spki'),
    INTERNAL_PUBLIC_KEY_WORKER: der(workerKeys.publicKey, 'spki'),
    OWNER_PRINCIPALS: 'responsavel@exemplo.example',
  },
  () => undefined,
);

describe('recuo da fila (o do tasks.tf)', () => {
  it('30 s, 60 s, 2 min, 4 min, 8 min e depois 10 min', () => {
    expect([1, 2, 3, 4, 5, 6, 7].map(backoffSeconds)).toEqual([30, 60, 120, 240, 480, 600, 600]);
  });
});

describe.skipIf(url === undefined)('fila de passos e relógio no PostgreSQL', () => {
  let pool: pg.Pool;
  let queue: PostgresStepQueue;
  let calls: { url: string; body: unknown; caller: string | undefined }[];
  let status: number;
  let dispatcher: StepTaskDispatcher;

  beforeAll(async () => {
    const admin = new pg.Client({ connectionString: url });
    await admin.connect();
    await admin.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await admin.query(`CREATE SCHEMA ${SCHEMA}`);
    await admin.end();
    pool = new pg.Pool({ connectionString: url, max: 4, options: `-c search_path=${SCHEMA}` });
    await ensureStepQueueSchema(pool);
    await ensureStepQueueSchema(pool);
    queue = new PostgresStepQueue(pool);
  });

  afterAll(async () => {
    await pool?.query(`DROP SCHEMA IF EXISTS ${SCHEMA} CASCADE`);
    await pool?.end();
  });

  beforeEach(async () => {
    await pool.query(`TRUNCATE ${STEP_TASKS_TABLE}, ${SCHEDULE_TABLE}`);
    calls = [];
    status = 200;
    const clock = new FakeClock();
    const verifier = internalVerifierFor(config, clock);
    dispatcher = new StepTaskDispatcher(
      pool,
      config,
      clock,
      new PinoLogger({ pinoHttp: { level: 'silent' } }),
    );
    dispatcher.fetchFn = async (input, init) => {
      const header = new Headers(init?.headers).get('authorization') ?? '';
      const verified = await verifier.verify('authorization', header, WORKER_URL);
      calls.push({
        url: input instanceof URL ? input.href : (input as string),
        body: JSON.parse(init?.body as string),
        caller: verified.ok ? verified.claims.email : undefined,
      });
      return new Response(null, { status });
    };
  });

  it('o mesmo passo da mesma execução vira uma task só; a consulta seguinte é outra', async () => {
    const task = { queue: 'provisioning', step: 'node.wait_ready', tenantId: TENANT, runId: RUN } as const;
    expect(await queue.enqueue(task)).toEqual({ taskId: `node_wait_ready-${RUN}`, created: true });
    expect(await queue.enqueue(task)).toEqual({ taskId: `node_wait_ready-${RUN}`, created: false });
    expect((await queue.enqueue({ ...task, poll: 2 })).created).toBe(true);
    // Terminada há mais de uma hora, o nome volta a valer (como no Cloud Tasks).
    await pool.query(`UPDATE ${STEP_TASKS_TABLE} SET done_at = now() - interval '2 hours'`);
    expect((await queue.enqueue(task)).created).toBe(true);
  });

  it('entrega ao cp-worker com o token interno dele, e só quando vence o agendamento', async () => {
    await queue.enqueue({ queue: 'lifecycle', step: 'deletion.start', tenantId: TENANT, runId: RUN });
    await queue.enqueue({
      queue: 'provisioning',
      step: 'preflight',
      tenantId: TENANT,
      runId: RUN,
      scheduleAt: new Date(Date.now() + 3_600_000),
    });
    expect(await dispatcher.dispatchDue()).toBe(1);
    expect(calls).toEqual([
      {
        url: `${WORKER_URL}/internal/steps/deletion.start`,
        body: { tenantId: TENANT, runId: RUN },
        caller: INTERNAL_IDENTITIES.worker,
      },
    ]);
    expect(await dispatcher.dispatchDue()).toBe(0);
    const { rows } = await pool.query<{ done: boolean }>(
      `SELECT done_at IS NOT NULL AS done FROM ${STEP_TASKS_TABLE} ORDER BY step`,
    );
    expect(rows.map((row) => row.done)).toEqual([true, false]);
  });

  it('falha volta com recuo e desiste depois de 8 tentativas', async () => {
    status = 500;
    await queue.enqueue({ queue: 'lifecycle', step: 'deletion.start', tenantId: TENANT, runId: RUN });
    expect(await dispatcher.dispatchDue()).toBe(1);
    const after = await pool.query<{ attempts: number; wait: number }>(
      `SELECT attempts, extract(epoch FROM run_at - now())::int AS wait FROM ${STEP_TASKS_TABLE}`,
    );
    expect(after.rows[0]?.attempts).toBe(1);
    expect(after.rows[0]?.wait).toBeGreaterThan(20);
    for (let attempt = 2; attempt <= MAX_ATTEMPTS; attempt += 1) {
      await pool.query(`UPDATE ${STEP_TASKS_TABLE} SET run_at = now()`);
      await dispatcher.dispatchDue();
    }
    const final = await pool.query<{ failed: boolean; done: boolean }>(
      `SELECT failed, done_at IS NOT NULL AS done FROM ${STEP_TASKS_TABLE}`,
    );
    expect(final.rows[0]).toEqual({ failed: true, done: true });
    expect(calls).toHaveLength(MAX_ATTEMPTS);
  });

  it('o relógio chama o tick uma vez por hora cheia, mesmo com duas voltas', async () => {
    await Promise.all([dispatcher.runSchedule(), dispatcher.runSchedule()]);
    await dispatcher.runSchedule();
    expect(calls.map((call) => [call.url, call.caller])).toEqual([
      [`${WORKER_URL}/internal/tick`, INTERNAL_IDENTITIES.worker],
    ]);
    await pool.query(`UPDATE ${SCHEDULE_TABLE} SET last_run = last_run - interval '1 hour'`);
    await dispatcher.runSchedule();
    expect(calls).toHaveLength(2);
  });
});
