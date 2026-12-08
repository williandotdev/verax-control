import type { WebEvidence } from '../weblogs/evidence.js';
import type { FindingDraft } from '../alerts/finding-draft.js';
import type { SeveritySignal } from '../alerts/severity-adjust.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';

/**
 * O volume do ataque contra o normal deste cliente (parte 3 da triagem mais certeira): nos ataques web de volume pelos logs
 * do ALB, a contagem da janela do alerta, por hora, contra a mesma hora dos 7 dias anteriores do mesmo balanceador, pelo
 * tráfego por país que já existe (`WebTrafficSlot` e `WebTrafficHour`; nenhuma tabela nova).
 *
 * **Recorte.** O limite das regras continua fixo (com o multiplicador do cliente): o histórico só entra na severidade, como
 * sinal fraco, e só eleva. A mediana de 7 dias que a regra 990407 já prevê (`RuleContext.baselines`) continua vazia: pedia
 * contagem por rota a cada 15 minutos, que o nó não guarda. O Cloudflare fica de fora: não há agregado por hora dele.
 *
 * | Regra    | O que conta no alerta (`evidence.counters`) | O que conta no histórico                        |
 * | -------- | ------------------------------------------- | ----------------------------------------------- |
 * | `990404` | requisições (a enumeração)                  | respostas 4xx (`clientErrors`)                  |
 * | `990405` | falhas de login de um endereço              | sonda, ferramenta ou falha de login (`flagged`, |
 * |          |                                             | mais `loginFailures`)                           |
 * | `990407` | falhas de login distribuídas                | o mesmo                                         |
 *
 * A falha de login conta à parte desde 04/12/2026 (`loginFailures`); antes, entrava em `flagged`. Cada linha conta num motivo
 * só (a falha de login com ferramenta é ataque, `weblogs/tally.ts`), então a soma das duas é a mesma conta dos dois lados da
 * mudança: a linha que é as duas coisas conta 1, e não 2.
 *
 * O normal é o maior entre a mediana dos 7 dias na mesma hora e o mesmo dia da semana (há 7 dias): a segunda-feira cheia não
 * faz a terça parecer quieta. Sobe quando a janela passa de `VOLUME_FACTOR` vezes o normal e do piso por hora (multiplicado
 * pelo multiplicador do cliente, como os limites das regras). Sem 7 dias de tráfego guardado do balanceador, nada (o
 * aprendizado).
 */

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
export const VOLUME_HISTORY_DAYS = 7;
/** O mesmo fator da mediana que a regra 990407 prevê (`THRESHOLDS.distributedBaselineFactor`). */
export const VOLUME_FACTOR = 5;
/** Abaixo disso, por hora (vezes o multiplicador), o volume nunca é "acima do normal". */
export const VOLUME_FLOOR_PER_HOUR = 60;
/** A janela mínima na conta da taxa: um intervalo de log do ALB. */
const MIN_WINDOW_MS = 5 * 60 * 1000;

export type VolumeCounter = 'flagged' | 'clientErrors';

const VOLUME_RULES: Readonly<
  Record<string, { counter: VolumeCounter; count: keyof WebEvidence['counters'] }>
> = {
  '990404': { counter: 'clientErrors', count: 'requests' },
  '990405': { counter: 'flagged', count: 'failures' },
  '990407': { counter: 'flagged', count: 'failures' },
};

export interface VolumeQuestion {
  /** `app/<nome>/<id>`, do recurso do alerta (`alb:<balanceador>`). */
  loadBalancer: string;
  counter: VolumeCounter;
  /** A contagem da janela, por hora. */
  perHour: number;
  /** A hora cheia (UTC) do fim da janela: o histórico é esta hora em cada um dos 7 dias anteriores. */
  hour: Date;
}

/** O alerta de volume que pode ser comparado com o histórico; null nos outros. */
export function volumeQuestion(draft: FindingDraft): VolumeQuestion | null {
  if (draft.logSource !== 'alb' || draft.evidence === undefined || draft.evidence.version !== 1) return null;
  const rule = VOLUME_RULES[draft.ruleId];
  if (rule === undefined || draft.resource === null || !draft.resource.startsWith('alb:')) return null;
  const from = Date.parse(draft.evidence.windowFrom);
  const to = Date.parse(draft.evidence.windowTo);
  if (!Number.isFinite(from) || !Number.isFinite(to) || to < from) return null;
  const count = draft.evidence.counters[rule.count];
  const perHour = Math.round((count * HOUR_MS) / Math.max(to - from, MIN_WINDOW_MS));
  return {
    loadBalancer: draft.resource.slice('alb:'.length),
    counter: rule.counter,
    perHour,
    hour: new Date(Math.floor(to / HOUR_MS) * HOUR_MS),
  };
}

/** As horas a comparar: a mesma hora em cada um dos 7 dias anteriores, do mais recente ao mais antigo. */
export function historyHours(hour: Date): Date[] {
  return Array.from({ length: VOLUME_HISTORY_DAYS }, (_, i) => new Date(hour.getTime() - (i + 1) * DAY_MS));
}

/** O normal por hora: o maior entre a mediana dos 7 dias e o mesmo dia da semana. `daily[i]` é o dia `i + 1` atrás. */
export function expectedPerHour(daily: readonly number[]): number {
  if (daily.length === 0) return 0;
  const sorted = [...daily].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)] ?? 0;
  return Math.max(median, daily[VOLUME_HISTORY_DAYS - 1] ?? 0);
}

/** O limite multiplicado, para cima (como `weblogs/rules.ts`). */
const scaled = (base: number, factor: number): number => Math.ceil(base * factor - 1e-9);

/** O sinal, se o volume passa do normal do cliente; null se não passa. */
export function volumeSignal(perHour: number, expected: number, multiplier: number): SeveritySignal | null {
  const factor = Number.isFinite(multiplier) && multiplier > 0 ? multiplier : 1;
  if (perHour < scaled(VOLUME_FLOOR_PER_HOUR, factor) || perHour < VOLUME_FACTOR * expected) return null;
  const number = (value: number): string => Math.round(value).toLocaleString('pt-BR');
  const normal =
    expected > 0
      ? `o normal neste horário nos últimos 7 dias é de até ${number(expected)} por hora`
      : 'nada disso neste horário nos últimos 7 dias';
  return {
    code: 'volume_above_baseline',
    direction: 'up',
    strength: 'weak',
    text: `Volume acima do normal deste cliente: cerca de ${number(perHour)} por hora, e ${normal}.`,
  };
}

/**
 * O histórico do balanceador para a pergunta: as contagens da mesma hora nos 7 dias anteriores e o multiplicador do cliente.
 * Null sem a fonte, sem 7 dias de tráfego guardado ou com a tabela de horas fora do ar. Pode lançar: quem chama ignora.
 *
 * As duas tabelas do tráfego numa instrução (as últimas 48 h ainda estão em intervalos de 5 minutos), filtradas pelo cliente
 * do alerta (`tenantId`, do coletor) e pelo balanceador dele.
 */
export async function readVolumeHistory(
  prisma: PrismaService,
  tenantId: string,
  question: VolumeQuestion,
): Promise<{ daily: number[]; multiplier: number } | null> {
  const db = prisma.forTenant(tenantId);
  const source = await db.webEngineState.findFirst({
    where: { loadBalancer: question.loadBalancer },
    select: { sourceId: true },
  });
  if (source === null) return null;
  const hours = historyHours(question.hour);
  const oldest = hours[hours.length - 1] ?? question.hour;
  // O aprendizado: o balanceador tem tráfego guardado desde, pelo menos, a hora mais antiga da comparação.
  const since = await db.webTrafficHour.findFirst({
    where: { sourceId: source.sourceId, hourStart: { lte: oldest } },
    select: { hourStart: true },
  });
  if (since === null) return null;
  const isoHours = hours.map((hour) => hour.toISOString());
  const end = new Date(question.hour.getTime() - DAY_MS + HOUR_MS);
  const rows = await prisma.db().$queryRaw<{ hour: Date; flagged: bigint; clientErrors: bigint }[]>`
    SELECT "hour", sum("flagged")::bigint AS "flagged", sum("clientErrors")::bigint AS "clientErrors"
    FROM (
      SELECT date_trunc('hour', "slotStart", 'UTC') AS "hour", "flagged" + "loginFailures" AS "flagged", "clientErrors"
      FROM "WebTrafficSlot"
      WHERE "tenantId" = ${tenantId}::uuid AND "sourceId" = ${source.sourceId}::uuid
        AND "slotStart" >= ${oldest}::timestamptz AND "slotStart" < ${end}::timestamptz
      UNION ALL
      SELECT "hourStart", "flagged" + "loginFailures", "clientErrors"
      FROM "WebTrafficHour"
      WHERE "tenantId" = ${tenantId}::uuid AND "sourceId" = ${source.sourceId}::uuid
        AND "hourStart" = ANY(${isoHours}::timestamptz[])
    ) AS traffic
    WHERE "hour" = ANY(${isoHours}::timestamptz[])
    GROUP BY "hour"`;
  const byHour = new Map(rows.map((row) => [new Date(row.hour).getTime(), Number(row[question.counter])]));
  const settings = await db.webSourceSettings.findUnique({
    where: { sourceId_tenantId: { sourceId: source.sourceId, tenantId } },
    select: { thresholdMultiplier: true },
  });
  return {
    daily: hours.map((hour) => byHour.get(hour.getTime()) ?? 0),
    multiplier: settings?.thresholdMultiplier ?? 1,
  };
}
