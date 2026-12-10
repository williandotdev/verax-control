import type { Prisma } from '../generated/prisma/client.js';
import { usageDay } from '../usage/usage-meter.js';

/**
 * O volume "analisado" (`AnalyzedUsageDay`): o que as consultas do log do WAF varreram na conta do cliente, por fonte e dia
 * do calendário de Brasília. À parte do plano: nada daqui entra no `IngestUsage` nem no `IngestUsageDay` (decisão do
 * responsável de 04/12/2026), e o custo das consultas é da AWS, na conta do cliente.
 *
 * Duas gravações por janela: o volume varrido logo depois das consultas, com ou sem resultado (a AWS já cobrou, e a janela
 * que falhou depois é consultada de novo, e paga de novo); e a janela (analisada ou pulada) na mesma transação que avança
 * o cursor, uma vez só.
 */
export interface AnalyzedWindow {
  tenantId: string;
  sourceId: string;
  at: Date;
  bytesScanned: number;
  records: number;
  queries: number;
  /** 1 pela janela analisada; 0 pelo volume das consultas e pela janela pulada (o teto do dia), que soma em `skipped`. */
  windows: number;
  skipped: number;
  /** 1 pela janela analisada em que as barradas dos IPs das listas foram contadas inteiras (ou não havia o que contar). */
  countedWindows?: number;
}

/** Quanto tempo as linhas ficam. */
export const ANALYZED_RETENTION_DAYS = 400;
const DAY_MS = 24 * 60 * 60 * 1000;

const whole = (value: number): bigint =>
  BigInt(Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, Math.round(value))));

export async function addAnalyzed(tx: Prisma.TransactionClient, window: AnalyzedWindow): Promise<void> {
  const day = usageDay(window.at);
  await tx.$executeRaw`
    INSERT INTO "AnalyzedUsageDay" AS held
      ("tenantId", "sourceId", "day", "bytesScanned", "records", "queries", "windows", "skipped", "countedWindows",
       "updatedAt")
    VALUES (
      ${window.tenantId}::uuid, ${window.sourceId}::uuid, ${day}::date, ${whole(window.bytesScanned)},
      ${whole(window.records)}, ${Math.max(0, window.queries)}, ${Math.max(0, window.windows)},
      ${Math.max(0, window.skipped)}, ${Math.max(0, window.countedWindows ?? 0)}, now()
    )
    ON CONFLICT ("tenantId", "sourceId", "day") DO UPDATE SET
      "bytesScanned" = held."bytesScanned" + EXCLUDED."bytesScanned",
      "records" = held."records" + EXCLUDED."records",
      "queries" = held."queries" + EXCLUDED."queries",
      "windows" = held."windows" + EXCLUDED."windows",
      "skipped" = held."skipped" + EXCLUDED."skipped",
      "countedWindows" = held."countedWindows" + EXCLUDED."countedWindows",
      "updatedAt" = now()`;
}

/** O que a fonte já varreu no dia (para o teto do dia). */
export async function scannedToday(
  db: Pick<Prisma.TransactionClient, 'analyzedUsageDay'>,
  source: { tenantId: string; sourceId: string },
  now: Date,
): Promise<number> {
  const row = await db.analyzedUsageDay.findUnique({
    where: {
      tenantId_sourceId_day: { tenantId: source.tenantId, sourceId: source.sourceId, day: usageDay(now) },
    },
    select: { bytesScanned: true },
  });
  return row === null ? 0 : Number(row.bytesScanned);
}

/** Tira o que passou da retenção, do cliente. */
export async function purgeAnalyzed(
  db: Pick<Prisma.TransactionClient, 'analyzedUsageDay'>,
  tenantId: string,
  now: Date,
): Promise<number> {
  const cutoff = new Date(usageDay(now).getTime() - ANALYZED_RETENTION_DAYS * DAY_MS);
  const { count } = await db.analyzedUsageDay.deleteMany({ where: { tenantId, day: { lt: cutoff } } });
  return count;
}
