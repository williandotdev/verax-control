import type { PrismaService } from '../common/prisma/prisma.service.js';
import { Prisma } from '../generated/prisma/client.js';
import { alertsByIds, isAlertId } from '../indexer/alert-queries.js';
import { alertEventExcerpt, MAX_ALERT_EVENT_BYTES } from './alert-event.js';
import type { AlertSearchClient } from './alert-sync.js';
import { evidenceBytes } from './finding-evidence.js';

/**
 * O evento do alerta dos achados gravados antes do `Finding.alertEvent` (sem cópia de log bruto, 04/12/2026): uma vez por
 * partida do worker, cada achado do Wazuh com o id do alerta (`rawEventId`) e sem o evento é buscado no indexer, e o evento
 * enxuto e mascarado (`alertEventExcerpt`, o mesmo da chegada) é gravado nele. Assim a evidência mínima desses achados não
 * depende do indexer, que vira só a fila da sincronização.
 *
 * - O índice de antes da atualização segue a retenção com que nasceu (30 dias no nó; `configure-indexer.sh` não troca a
 *   política dos índices que já existem), então os achados de até `ALERT_EVENT_BACKFILL_WINDOW_DAYS` dias ainda acham o
 *   evento. O achado mais antigo, ou cujo índice já saiu, fica sem ele, como ficaria antes.
 * - Em lotes de `ALERT_EVENT_BACKFILL_BATCH` (uma consulta ao indexer por lote), até `MAX_BATCHES` lotes por execução; a
 *   execução seguinte continua do último achado visto (o cursor fica na memória). Passado o último, a tarefa só volta a
 *   olhar na próxima partida do worker, e aí só os que ainda faltam.
 * - Idempotente e sem disputa: grava só onde o evento ainda é nulo (a chegada e outra réplica não são sobrescritas), num
 *   `UPDATE` que não mexe no `updatedAt` (o achado não mudou para quem o lê).
 * - O relatório (contagens) vai para o log; nada do evento.
 */

export const ALERT_EVENT_BACKFILL = 'alert-event-backfill';
/** Achados por consulta ao indexer (o teto do `terms` das consultas da API). */
export const ALERT_EVENT_BACKFILL_BATCH = 100;
/** Até onde olhar para trás: a retenção do índice do nó antes desta versão (30 dias), com um dia de folga. */
export const ALERT_EVENT_BACKFILL_WINDOW_DAYS = 31;
/** Pausa entre as execuções (enquanto há achado para ver; depois, a execução só confere que acabou). */
export const ALERT_EVENT_BACKFILL_INTERVAL_MS = 60_000;
/** Orçamento de uma execução no agendador. */
export const ALERT_EVENT_BACKFILL_BUDGET_MS = 5 * 60_000;
/** Lotes por execução: um atraso grande é lido em várias execuções. */
const MAX_BATCHES = 20;
const DAY_MS = 24 * 60 * 60 * 1000;

export interface AlertEventBackfillOptions {
  batch?: number;
  maxBatches?: number;
  windowDays?: number;
  now?: () => Date;
}

/** Só contagens: quantos achados ganharam o evento, quantos não o acharam no indexer, e se a passada terminou. */
export interface AlertEventBackfillReport {
  filled: number;
  missing: number;
  done: boolean;
}

export class AlertEventBackfill {
  /** O último achado visto nesta passada (os ids crescem; o lote seguinte começa depois dele). */
  private cursor: string | null = null;
  private done = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly indexer: AlertSearchClient,
    private readonly options: AlertEventBackfillOptions = {},
  ) {}

  async runOnce(signal?: AbortSignal): Promise<AlertEventBackfillReport> {
    const report: AlertEventBackfillReport = { filled: 0, missing: 0, done: this.done };
    if (this.done) return report;
    const batch = this.options.batch ?? ALERT_EVENT_BACKFILL_BATCH;
    const windowDays = this.options.windowDays ?? ALERT_EVENT_BACKFILL_WINDOW_DAYS;
    const since = new Date((this.options.now?.() ?? new Date()).getTime() - windowDays * DAY_MS);
    const db = this.prisma.db();
    for (let round = 0; round < (this.options.maxBatches ?? MAX_BATCHES); round += 1) {
      signal?.throwIfAborted();
      const rows = await db.finding.findMany({
        where: {
          source: 'wazuh',
          rawEventId: { not: null },
          alertEvent: { equals: Prisma.DbNull },
          occurredAt: { gte: since },
          ...(this.cursor !== null && { id: { gt: this.cursor } }),
        },
        orderBy: { id: 'asc' },
        take: batch,
        select: { id: true, rawEventId: true },
      });
      const last = rows.at(-1);
      if (last !== undefined) this.cursor = last.id;
      const documents = await this.documentsOf(rows.map((row) => row.rawEventId));
      for (const row of rows) {
        const document = row.rawEventId === null ? undefined : documents.get(row.rawEventId);
        const event = document === undefined ? null : alertEventExcerpt(document);
        if (event === null || evidenceBytes(event) > MAX_ALERT_EVENT_BYTES) {
          report.missing += 1;
          continue;
        }
        report.filled += await db.$executeRaw`
          UPDATE "Finding" SET "alertEvent" = ${JSON.stringify(event)}::jsonb
          WHERE "id" = ${row.id}::uuid AND "alertEvent" IS NULL`;
      }
      if (rows.length < batch) {
        this.done = true;
        break;
      }
    }
    report.done = this.done;
    return report;
  }

  /** Os documentos do indexer pelos ids dos alertas (o primeiro de cada id), numa consulta só. */
  private async documentsOf(ids: readonly (string | null)[]): Promise<Map<string, unknown>> {
    const wanted = [...new Set(ids.filter((id): id is string => id !== null && isAlertId(id)))];
    const documents = new Map<string, unknown>();
    if (wanted.length === 0) return documents;
    for (const hit of await this.indexer.search(alertsByIds(wanted))) {
      const id = hit.source['id'];
      if (typeof id === 'string' && !documents.has(id)) documents.set(id, hit.source);
    }
    return documents;
  }
}
