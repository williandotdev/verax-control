import {
  type CloudWatchLogsClient,
  GetQueryResultsCommand,
  StartQueryCommand,
  StopQueryCommand,
} from '@aws-sdk/client-cloudwatch-logs';
import { commandName } from '../aws/discovery/read-only.js';
import { discoveryErrorCode } from '../aws/discovery/discovery.js';
import { abortableSleep, type Sleep } from '../aws/findings/throttle.js';
import { AwsConnectionError, awsErrorName } from '../aws/web-identity.js';
import type { ResultField } from './rows.js';

/**
 * As consultas do CloudWatch Logs Insights na conta do cliente: o único caminho do worker até o log do WAF.
 *
 * **A trava.** O cliente só deixa passar `StartQuery`, `GetQueryResults` e `StopQuery` (esta só para parar a consulta da
 * própria Verax que passou do tempo). Qualquer outro comando é recusado aqui, antes da rede, mesmo que o papel do cliente
 * tivesse a permissão: nenhuma leitura linha a linha (`GetLogEvents`, `FilterLogEvents`) e nenhuma escrita.
 *
 * **O custo.** Cada consulta varre a janela pedida do grupo, e a AWS cobra o volume varrido na conta do cliente. O
 * `bytesScanned` das estatísticas volta junto, também na consulta que falha ou passa do tempo (a varredura já foi feita),
 * para o medidor do volume analisado.
 */

export type LogsSender = Pick<CloudWatchLogsClient, 'send'>;

/** Os comandos que o cliente do log do WAF deixa passar. */
const INSIGHTS_COMMANDS: ReadonlySet<string> = new Set([
  'StartQueryCommand',
  'GetQueryResultsCommand',
  'StopQueryCommand',
]);

/** Tentativa de mandar um comando que não é das consultas. A mensagem só tem o nome do comando. */
export class InsightsCommandRefused extends Error {
  constructor(readonly command: string) {
    super(`o log do WAF só é lido por consultas agregadas: ${command} foi recusado`);
    this.name = 'InsightsCommandRefused';
  }
}

export function assertInsightsCommand(command: unknown): void {
  const name = commandName(command);
  if (!INSIGHTS_COMMANDS.has(name)) throw new InsightsCommandRefused(name || 'comando desconhecido');
}

/** Tempo máximo de cada chamada. */
export const INSIGHTS_CALL_TIMEOUT_MS = 15_000;

/** O cliente com a trava, o sinal da execução e o tempo de cada chamada. */
export function insightsClient(
  raw: LogsSender,
  signal: AbortSignal,
  callTimeoutMs = INSIGHTS_CALL_TIMEOUT_MS,
): LogsSender {
  const target: { send(command: unknown, options: unknown): Promise<unknown> } = raw;
  const send = (command: unknown): Promise<unknown> => {
    assertInsightsCommand(command);
    signal.throwIfAborted();
    return target.send(command, {
      abortSignal: AbortSignal.any([signal, AbortSignal.timeout(callTimeoutMs)]),
    });
  };
  return { send };
}

export interface InsightsStatistics {
  bytesScanned: number;
  recordsScanned: number;
}

export const NO_STATISTICS: InsightsStatistics = { bytesScanned: 0, recordsScanned: 0 };

export interface InsightsResult {
  rows: ResultField[][];
  statistics: InsightsStatistics;
}

/**
 * O que a falha de uma consulta diz:
 * - `denied`: o papel não tem a permissão (o template sem `logs:StartQuery`, ou o grupo fora do que o papel lê);
 * - `missing`: o grupo não existe mais;
 * - `throttled`: a AWS limitou (consultas ao mesmo tempo na conta, requisições por segundo);
 * - `rejected`: a AWS recusou a consulta (o texto ou um parâmetro), defeito nosso;
 * - `timeout`: a consulta não terminou no tempo;
 * - `failed`: o resto (o nome do erro vai em `detail`).
 */
export type InsightsFailure = 'denied' | 'missing' | 'throttled' | 'rejected' | 'timeout' | 'failed';

export class InsightsQueryError extends Error {
  constructor(
    readonly failure: InsightsFailure,
    /** A ação do IAM negada (`denied`) ou o nome do erro. */
    readonly detail: string,
    /** O que a AWS já varreu antes da falha. */
    readonly statistics: InsightsStatistics = NO_STATISTICS,
  ) {
    super(`consulta do log do WAF: ${failure}`);
    this.name = 'InsightsQueryError';
  }
}

const THROTTLED = new Set([
  'LimitExceededException',
  'ThrottlingException',
  'Throttling',
  'TooManyRequestsException',
  'ServiceQuotaExceededException',
]);
const REJECTED = new Set(['MalformedQueryException', 'InvalidParameterException', 'ValidationException']);
const DENIED = new Set(['AccessDeniedException', 'AccessDenied', 'UnauthorizedOperation']);

/** A falha de uma chamada, pelo nome do erro da AWS. O cancelamento, a sessão que caiu e a trava sobem como estão. */
function classify(error: unknown, action: string, signal: AbortSignal): InsightsQueryError {
  if (signal.aborted || error instanceof AwsConnectionError || error instanceof InsightsCommandRefused) {
    throw error;
  }
  const name = awsErrorName(error);
  if (DENIED.has(name)) return new InsightsQueryError('denied', action);
  if (name === 'ResourceNotFoundException') return new InsightsQueryError('missing', name);
  if (THROTTLED.has(name)) return new InsightsQueryError('throttled', name);
  if (REJECTED.has(name)) return new InsightsQueryError('rejected', name);
  return new InsightsQueryError('failed', discoveryErrorCode(error));
}

function statisticsOf(value: unknown): InsightsStatistics {
  const stats = value as { bytesScanned?: unknown; recordsScanned?: unknown } | undefined;
  const number = (item: unknown): number =>
    typeof item === 'number' && Number.isFinite(item) && item > 0
      ? Math.min(Number.MAX_SAFE_INTEGER, Math.round(item))
      : 0;
  return { bytesScanned: number(stats?.bytesScanned), recordsScanned: number(stats?.recordsScanned) };
}

export interface QueryRequest {
  logGroup: string;
  /** Em segundos, com o fim incluído (`queries.ts`, `queryRange`). */
  startTime: number;
  endTime: number;
  queryString: string;
}

export interface QueryOptions {
  signal: AbortSignal;
  /** Espera entre as leituras do resultado. */
  pollMs?: number;
  /** Tempo máximo da consulta inteira. */
  timeoutMs?: number;
  sleep?: Sleep;
  elapsed?: () => number;
}

export const INSIGHTS_POLL_MS = 1_000;
export const INSIGHTS_QUERY_TIMEOUT_MS = 90_000;

/**
 * Roda uma consulta e espera o resultado. Passado o tempo, pede à AWS que pare a consulta (`StopQuery`, que pode não ter a
 * permissão: a recusa é ignorada) e falha com `timeout`.
 */
export async function runInsightsQuery(
  client: LogsSender,
  request: QueryRequest,
  {
    signal,
    pollMs = INSIGHTS_POLL_MS,
    timeoutMs = INSIGHTS_QUERY_TIMEOUT_MS,
    sleep = abortableSleep,
    elapsed = () => performance.now(),
  }: QueryOptions,
): Promise<InsightsResult> {
  let queryId: string | undefined;
  try {
    const started = await client.send(
      new StartQueryCommand({
        logGroupNames: [request.logGroup],
        startTime: request.startTime,
        endTime: request.endTime,
        queryString: request.queryString,
      }),
    );
    queryId = started.queryId;
  } catch (error) {
    throw classify(error, 'logs:StartQuery', signal);
  }
  if (typeof queryId !== 'string' || queryId === '') throw new InsightsQueryError('failed', 'NoQueryId');
  const begin = elapsed();
  let statistics = NO_STATISTICS;
  for (;;) {
    let response;
    try {
      response = await client.send(new GetQueryResultsCommand({ queryId }));
    } catch (error) {
      const failure = classify(error, 'logs:GetQueryResults', signal);
      throw new InsightsQueryError(failure.failure, failure.detail, statistics);
    }
    statistics = statisticsOf(response.statistics);
    const status = response.status;
    if (status === 'Complete') {
      const rows = (response.results ?? []).map((row) => row.map(({ field, value }) => ({ field, value })));
      return { rows, statistics };
    }
    if (status === 'Failed' || status === 'Cancelled' || status === 'Unknown') {
      throw new InsightsQueryError('failed', `Query${status}`, statistics);
    }
    if (status === 'Timeout' || elapsed() - begin >= timeoutMs) {
      if (status !== 'Timeout') await stopQuietly(client, queryId);
      throw new InsightsQueryError('timeout', 'QueryTimeout', statistics);
    }
    await sleep(pollMs, signal);
  }
}

async function stopQuietly(client: LogsSender, queryId: string): Promise<void> {
  try {
    await client.send(new StopQueryCommand({ queryId }));
  } catch {
    // Sem a permissão, a AWS para a consulta sozinha no tempo máximo dela; a varredura já foi contada.
  }
}
