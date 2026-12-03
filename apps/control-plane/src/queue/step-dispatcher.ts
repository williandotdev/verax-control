import { Inject, Injectable, type OnApplicationBootstrap, type OnApplicationShutdown } from '@nestjs/common';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import type pg from 'pg';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { internalSignerFor } from '../internal/internal-token.js';
import type { IdTokenSource } from '../status/id-token.js';
import { POSTGRES_POOL } from '../firestore/firestore.module.js';
import { SCHEDULE_TABLE, STEP_TASKS_TABLE } from './postgres-step-queue.js';

/**
 * O entregador da fila de passos e o relógio fora da GCP (`CP_PLATFORM=aws`), dentro do cp-worker: faz o que o Cloud
 * Tasks e o Cloud Scheduler faziam, pelo mesmo caminho HTTP e a mesma guarda das rotas internas (`worker-caller.ts`),
 * com o token interno do próprio cp-worker (a identidade que ocupa o lugar das tasks e do Scheduler).
 *
 * - Fila (`tasks.tf`): até 2 entregas por vez; nova tentativa com recuo de 30 s dobrando até 10 min, até 8 tentativas;
 *   prazo de 15 min por entrega. Uma linha presa por um processo que caiu volta a valer quando a trava vence.
 * - Relógio: `POST /internal/tick` uma vez por hora cheia (o `0 * * * *` do Scheduler). A tabela `cp_schedule` garante
 *   uma execução por hora mesmo com reinício.
 */
export const DISPATCH_INTERVAL_MS = 5_000;
export const MAX_CONCURRENT_DISPATCHES = 2;
export const MAX_ATTEMPTS = 8;
const MIN_BACKOFF_SECONDS = 30;
const MAX_BACKOFF_SECONDS = 600;
const MAX_DOUBLINGS = 4;
/** O prazo de uma entrega (o `dispatchDeadline` das tasks e o `attempt_deadline` do Scheduler). */
const DISPATCH_DEADLINE_MS = 15 * 60_000;
/** A trava da linha cobre o prazo da entrega com folga. */
const LOCK_MINUTES = 16;

/** As tarefas periódicas: nome → caminho no cp-worker. */
export const SCHEDULED_JOBS = { tick: '/internal/tick' } as const;

/** O recuo depois da tentativa `attempt` (1 = a primeira), em segundos: 30, 60, 120, 240, 480 e depois 600. */
export function backoffSeconds(attempt: number): number {
  const doublings = Math.min(Math.max(attempt - 1, 0), MAX_DOUBLINGS + 1);
  return Math.min(MIN_BACKOFF_SECONDS * 2 ** doublings, MAX_BACKOFF_SECONDS);
}

interface ClaimedTask {
  id: string;
  step: string;
  body: unknown;
  attempts: number;
}

@Injectable()
export class StepTaskDispatcher implements OnApplicationBootstrap, OnApplicationShutdown {
  private timer: NodeJS.Timeout | undefined;
  private dispatching = false;
  private ticking = false;
  private readonly tokens: IdTokenSource;
  /** Só nos testes: outro `fetch`. */
  fetchFn: typeof fetch = (input, init) => fetch(input, init);

  constructor(
    @Inject(POSTGRES_POOL) private readonly pool: pg.Pool,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @Inject(CLOCK) clock: Clock,
    @InjectPinoLogger(StepTaskDispatcher.name) private readonly logger: PinoLogger,
  ) {
    this.tokens = internalSignerFor(config, clock);
  }

  onApplicationBootstrap(): void {
    this.timer = setInterval(() => void this.poll(), DISPATCH_INTERVAL_MS);
    this.timer.unref();
  }

  onApplicationShutdown(): void {
    if (this.timer !== undefined) clearInterval(this.timer);
    this.timer = undefined;
  }

  /** Uma volta: entrega o que venceu e confere o relógio. Exposta para os testes. */
  async poll(): Promise<void> {
    await Promise.all([this.dispatchDue(), this.runSchedule()]);
  }

  async dispatchDue(): Promise<number> {
    if (this.dispatching) return 0;
    this.dispatching = true;
    try {
      const claimed = await this.pool.query<ClaimedTask>(
        `UPDATE ${STEP_TASKS_TABLE} SET locked_until = now() + interval '${LOCK_MINUTES} minutes',
           attempts = attempts + 1
         WHERE id IN (
           SELECT id FROM ${STEP_TASKS_TABLE}
           WHERE done_at IS NULL AND run_at <= now() AND (locked_until IS NULL OR locked_until < now())
           ORDER BY run_at LIMIT $1 FOR UPDATE SKIP LOCKED)
         RETURNING id, step, body, attempts`,
        [MAX_CONCURRENT_DISPATCHES],
      );
      await Promise.all(claimed.rows.map((task) => this.deliver(task)));
      return claimed.rows.length;
    } catch (error) {
      this.logger.error(
        { event: 'step_dispatch_failed', error: error instanceof Error ? error.name : 'unknown' },
        'fila de passos indisponível',
      );
      return 0;
    } finally {
      this.dispatching = false;
    }
  }

  async runSchedule(): Promise<void> {
    if (this.ticking) return;
    this.ticking = true;
    try {
      for (const [name, path] of Object.entries(SCHEDULED_JOBS)) {
        // Uma vez por hora cheia: só quem atualiza a linha (ou a cria) nesta hora chama o worker.
        const due = await this.pool.query(
          `INSERT INTO ${SCHEDULE_TABLE} (name, last_run) VALUES ($1, date_trunc('hour', now()))
           ON CONFLICT (name) DO UPDATE SET last_run = EXCLUDED.last_run
           WHERE ${SCHEDULE_TABLE}.last_run < EXCLUDED.last_run
           RETURNING name`,
          [name],
        );
        if ((due.rowCount ?? 0) === 0) continue;
        const status = await this.post(path, {});
        this.logger.info({ event: 'schedule_run', job: name, status }, 'relógio');
      }
    } catch (error) {
      this.logger.error(
        { event: 'schedule_failed', error: error instanceof Error ? error.name : 'unknown' },
        'relógio falhou',
      );
    } finally {
      this.ticking = false;
    }
  }

  private async deliver(task: ClaimedTask): Promise<void> {
    let status: number | undefined;
    try {
      status = await this.post(`/internal/steps/${task.step}`, task.body);
    } catch {
      status = undefined;
    }
    if (status !== undefined && status >= 200 && status < 300) {
      await this.pool.query(
        `UPDATE ${STEP_TASKS_TABLE} SET done_at = now(), locked_until = NULL, last_status = $2 WHERE id = $1`,
        [task.id, status],
      );
      return;
    }
    if (task.attempts >= MAX_ATTEMPTS) {
      await this.pool.query(
        `UPDATE ${STEP_TASKS_TABLE} SET done_at = now(), failed = true, locked_until = NULL, last_status = $2
         WHERE id = $1`,
        [task.id, status ?? null],
      );
      this.logger.error(
        { event: 'step_task_gave_up', task: task.id, status: status ?? 'network', attempts: task.attempts },
        'passo desistido depois das tentativas da fila',
      );
      return;
    }
    await this.pool.query(
      `UPDATE ${STEP_TASKS_TABLE} SET run_at = now() + make_interval(secs => $2), locked_until = NULL,
         last_status = $3 WHERE id = $1`,
      [task.id, backoffSeconds(task.attempts), status ?? null],
    );
    this.logger.warn(
      { event: 'step_task_retry', task: task.id, status: status ?? 'network', attempts: task.attempts },
      'passo de volta à fila',
    );
  }

  /** `POST <WORKER_URL><path>` com o token interno do cp-worker; devolve o status HTTP. */
  private async post(path: string, body: unknown): Promise<number> {
    const base = this.config.WORKER_URL;
    if (base === undefined) throw new Error('WORKER_URL ausente');
    const token = await this.tokens.get(base);
    const response = await this.fetchFn(new URL(path, base), {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(DISPATCH_DEADLINE_MS),
    });
    await response.arrayBuffer().catch(() => undefined);
    return response.status;
  }
}
