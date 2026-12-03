import type pg from 'pg';
import { runSchemaStatements } from '../firestore/postgres-document-store.js';
import {
  assertStepTask,
  type EnqueuedStep,
  type StepQueue,
  type StepTask,
  stepTaskBody,
  stepTaskId,
} from './step-queue.js';

/**
 * A fila de passos fora da GCP (`CP_PLATFORM=aws`), no mesmo PostgreSQL do estado, no lugar do Cloud Tasks: cada task
 * é uma linha de `cp_step_tasks`, entregue pelo `StepTaskDispatcher` do cp-worker como o Cloud Tasks entregava (um
 * `POST <WORKER_URL>/internal/steps/<passo>` com `{tenantId, runId, poll?}`, agora com o token interno do cp-worker).
 *
 * O id é o do Cloud Tasks (`stepTaskId`), por fila: enfileirar de novo o mesmo passo da mesma execução não cria outra
 * task (`created: false`). Como no Cloud Tasks, o nome volta a valer uma hora depois de a task terminar.
 */
export const STEP_TASKS_TABLE = 'cp_step_tasks';
/** O relógio (o que o Cloud Scheduler chamava): a última hora em que cada tarefa periódica rodou. */
export const SCHEDULE_TABLE = 'cp_schedule';

export const STEP_QUEUE_SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS ${STEP_TASKS_TABLE} (
    id text PRIMARY KEY,
    queue text NOT NULL,
    step text NOT NULL,
    body jsonb NOT NULL,
    run_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    done_at timestamptz,
    failed boolean NOT NULL DEFAULT false,
    last_status integer,
    created_at timestamptz NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS ${STEP_TASKS_TABLE}_due ON ${STEP_TASKS_TABLE} (run_at) WHERE done_at IS NULL`,
  `CREATE TABLE IF NOT EXISTS ${SCHEDULE_TABLE} (
    name text PRIMARY KEY,
    last_run timestamptz NOT NULL
  )`,
];

/** Cria as tabelas da fila e do relógio, se não existirem. Idempotente. */
export async function ensureStepQueueSchema(pool: pg.Pool): Promise<void> {
  await runSchemaStatements(pool, STEP_QUEUE_SCHEMA_SQL);
}

export class PostgresStepQueue implements StepQueue {
  constructor(private readonly pool: pg.Pool) {}

  async enqueue(task: StepTask): Promise<EnqueuedStep> {
    assertStepTask(task);
    const taskId = stepTaskId(task.step, task.runId, task.poll);
    const result = await this.pool.query(
      `INSERT INTO ${STEP_TASKS_TABLE} (id, queue, step, body, run_at)
       VALUES ($1, $2, $3, $4::jsonb, COALESCE($5::timestamptz, now()))
       ON CONFLICT (id) DO UPDATE SET
         step = EXCLUDED.step, body = EXCLUDED.body, run_at = EXCLUDED.run_at, attempts = 0, locked_until = NULL,
         done_at = NULL, failed = false, last_status = NULL, created_at = now()
       WHERE ${STEP_TASKS_TABLE}.done_at IS NOT NULL AND ${STEP_TASKS_TABLE}.done_at < now() - interval '1 hour'
       RETURNING id`,
      [
        `${task.queue}/${taskId}`,
        task.queue,
        task.step,
        JSON.stringify(stepTaskBody(task)),
        task.scheduleAt?.toISOString() ?? null,
      ],
    );
    return { taskId, created: (result.rowCount ?? 0) > 0 };
  }
}
