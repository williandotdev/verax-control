import {
  AWS_WAZUH_AWAITING_APPLY,
  AWS_WAZUH_NO_PROGRESS,
  AWS_WAZUH_RUN_FAILING,
  type AwsCollectionErrorCode,
  type AwsSourceState,
} from '@verax/shared';
import { AuditService } from '../common/audit/audit.service.js';
import type { PrismaService } from '../common/prisma/prisma.service.js';
import { scopeToTenant } from '../common/prisma/tenant-scope.js';
import {
  findWazuhMarker,
  findWazuhRuns,
  type WazuhMarkerLookup,
  type WazuhProgress,
  type WazuhRunProgress,
  type WazuhSourceMarker,
} from './wazuh-progress.js';
import {
  type PlannedWazuhSource,
  type WazuhObjectPrefix,
  wazuhReadFrom,
  type WazuhSourceRow,
} from './wazuh-sources.js';

/**
 * A saúde da coleta de cada fonte da AWS lida pelo Wazuh do nó (onboarding self-service): o estado e os horários que a
 * tela das fontes mostra, gravados pela tarefa `wazuh-config` do worker a partir de três coisas que ela já tem em mãos:
 * a lista que o manager deve ler (`planWazuhSources`), o que o host respondeu da aplicação dela (o sinal `applied` e o
 * do token) e até onde o módulo já leu cada fonte (o sinal `progress`).
 *
 * O caminho de uma fonte autorizada (`AWS_WAZUH_SOURCE_STATE_CODES` em `packages/shared`):
 *
 * 1. `authorized` (`awaiting_collector`): acabou de ser autorizada;
 * 2. `configuring` (`awaiting_apply`): está na lista, e o host ainda não aplicou a lista de agora no manager;
 * 3. `waiting_events`: aplicada, e o módulo ainda não leu nada dela desde o início da coleta (`collectFrom`);
 * 4. `collecting`: o módulo leu um objeto (ou um evento do grupo) dela desde o início da coleta. Aí ficam o horário da
 *    leitura (`lastIngestedAt`), o do evento mais recente (`lastEventAt`) e o atraso entre os dois (`lagSeconds`: quanto
 *    tempo depois de gravado na AWS o evento entrou no nó, medido no último objeto lido, e não quanto tempo faz que
 *    nada chega: uma conta quieta não fica "atrasada");
 * 5. `stalled` (`no_progress`), só nas fontes contínuas (a trilha do CloudTrail e os flow logs): o módulo não lê nada
 *    dela há mais de 2 horas **e** a origem tem objeto novo, de mais de 30 min, que ele não leu (uma listagem barata do
 *    bucket). Sem objeto novo, a conta só está quieta, e a fonte segue como estava;
 * 6. `stalled` (`run_failing`), em qualquer fonte de bucket, e vale mais que o `no_progress`: pelo registro do manager
 *    (a parte `runs` do sinal), nas últimas `WAZUH_FAILING_RUNS` passagens do módulo, uma atrás da outra, a execução
 *    do bucket dela terminou com erro, e o marcador dela não andou desde a primeira. O módulo só grava os marcadores no
 *    fim: cada execução relê o mesmo trecho (e manda os mesmos eventos ao analysisd de novo). Com dois blocos do mesmo
 *    bucket na lista, a contagem é da chave, e o marcador de cada fonte (filtrado pela região) separa a que lê da que
 *    não lê. A fonte sai daí quando o marcador anda ou uma passagem inteira dá certo; sem a informação (a troca diária
 *    do registro do manager), fica como está.
 *
 * `ingestion_error`: a fonte ficou de fora da lista (o motivo é o código, `AWS_WAZUH_SOURCE_EXCLUSION_CODES`); o token do
 * Google do host parou (`aws_token_stale`, nada é lido sem ele); ou a lista de agora não foi aplicada
 * (`wazuh_apply_failed`) e a fonte ainda não tinha entrado no manager. A fonte que o manager já lia segue pelo marcador
 * dela: o manager continua com a configuração anterior, que a tem.
 *
 * `lastSyncAt` é a última vez que o nó confirmou a fonte na configuração que o manager roda, com o token em dia e o
 * marcador dela lido (o módulo passa por todas as fontes a cada 5 min; ele não registra cada passagem). `permission_error`
 * e `source_missing` não são daqui: a descoberta os grava, e a fonte nesses estados nem chega a este arquivo.
 *
 * **A retomada** (`resumeDay`). O módulo da AWS do Wazuh 4.14 começa cada fonte do maior entre o `only_logs_after` da
 * lista e o último objeto que ele já leu dela (o marcador), e o marcador fica no volume do manager, fora do banco.
 * Quando o nó troca de máquina (o banco restaurado, o volume novo) ou o volume se perde, sobra só o `only_logs_after`: o
 * módulo recomeçaria do início da coleta e traria de novo tudo o que já entrou (alertas repetidos e o volume contado
 * duas vezes). O banco sabe até onde a fonte foi lida (`lastEventAt`); o ponto de retomada (`resumeFrom`) é o dia desse
 * evento, gravado só em três momentos:
 *
 * - **o manager vai subir ou reiniciar de qualquer jeito** (`restartResume`, antes de a tarefa calcular a geração): sem
 *   o sinal `applied` (o nó acabou de partir, e o host ainda não aplicou lista nenhuma) ou com a lista de agora
 *   diferente da que o host tentou por último. A troca não custa um reinício a mais. São os casos da máquina nova: o
 *   worker sobe antes do Wazuh (`start.sh up` antes do `wazuh-up`), e a primeira configuração do manager já sai do dia
 *   certo; e o banco restaurado com o manager no ar, cuja lista é outra (a do banco vazio era a aplicada);
 * - **o módulo não tem marcador da fonte** que já tinha lido algo (o volume se perdeu com o nó no ar; `resumePoint`);
 * - **o marcador mais avançado da fonte é anterior ao dia do ponto de retomada** (o volume voltou de uma cópia antiga).
 *
 * Fora deles o ponto fica como está: ele nunca muda porque o dia virou nem porque a leitura andou, e só anda para a
 * frente. Com a lista aplicada e o módulo guardando os marcadores, nada disso acontece, e a lista não muda. Pelo
 * marcador, cada gravação muda a lista e reinicia o manager uma vez. Nos buckets, adiantar o ponto não pula evento: o
 * módulo só grava os marcadores no banco dele quando termina a passagem pelo bucket (um `commit` só), então o que falta
 * ler é posterior ao último evento lido, com a folga da virada do dia (`WAZUH_RESUME_MARGIN_MS`). Nos grupos do
 * CloudWatch Logs, pula num caso: o módulo guarda o fim lido de cada stream e recomeça do `only_logs_after` o stream
 * cujo fim lido é anterior a ele, e o ponto é o dia do evento mais recente do grupo (o sinal agrupa por grupo). Um
 * evento atrasado de um stream parado desde antes desse dia, com horário entre o fim lido e o ponto, fica de fora,
 * também com o volume no lugar (o primeiro momento acima acontece a cada partida do nó). É o preço de não reler o grupo
 * inteiro numa máquina nova; o limite está em `docs/runbooks/migracao-no-wazuh.md`. O que a retomada relê é, no
 * máximo, o dia do último evento.
 *
 * Cada mudança é gravada pelo escopo do cliente da fonte, só se a fonte ainda estiver como foi lida (uma revogação ou a
 * descoberta no meio ganham). A trilha de auditoria só recebe o que importa: a primeira coleta de uma fonte, a entrada
 * num erro ou na parada, a saída deles e a retomada por marcador perdido. O resto (a espera, os horários a cada leitura,
 * o ponto de retomada gravado antes de o manager subir ou reiniciar) não vai para a trilha.
 */

/** A coleta no nó, como a tarefa `wazuh-config` a resume: aplicada, esperando a aplicação, ou o aviso do nó inteiro. */
export type WazuhNodeState = 'ok' | 'pending' | AwsCollectionErrorCode;

/** Depois de quanto tempo sem leitura uma fonte contínua tem a origem conferida. */
export const WAZUH_STALL_AFTER_MS = 2 * 60 * 60 * 1000;
/** O objeto novo só conta como não lido depois disso (o módulo passa a cada 5 min, e a entrega tem o tempo dela). */
export const WAZUH_STALL_OBJECT_AGE_MS = 30 * 60 * 1000;
/** Cada fonte tem a origem conferida no máximo a cada 30 min... */
export const WAZUH_STALL_CHECK_EVERY_MS = 30 * 60 * 1000;
/** ...e no máximo 10 fontes por execução da tarefa. */
export const WAZUH_STALL_CHECKS_PER_RUN = 10;

/** Em quantas passagens seguidas com erro no bucket, sem marcador novo, a fonte fica parada com `run_failing`. */
export const WAZUH_FAILING_RUNS = 3;

/** As fontes contínuas: numa conta em uso, sempre há objeto novo. As outras ficam quietas sem ser problema. */
const CONTINUOUS_KINDS: readonly string[] = ['cloudtrail', 'vpc_flow_logs'];
/** Os estados em que a fonte já entrou na configuração que o manager roda. */
const APPLIED_STATES: readonly string[] = ['waiting_events', 'collecting', 'stalled'];

export interface WazuhSourceHealthValues {
  state: AwsSourceState;
  stateCode: string | null;
  lastSyncAt: Date | null;
  lastEventAt: Date | null;
  lastIngestedAt: Date | null;
  lagSeconds: number | null;
}

export interface SourceHealthContext {
  now: Date;
  node: WazuhNodeState;
  /** O sinal `progress` de agora; null sem ele, fora do formato ou velho demais. */
  progress: WazuhProgress | null;
}

const time = (date: Date | null): number | null => date?.getTime() ?? null;

function kept(row: WazuhSourceRow): Omit<WazuhSourceHealthValues, 'state' | 'stateCode'> {
  return {
    lastSyncAt: row.lastSyncAt,
    lastEventAt: row.lastEventAt,
    lastIngestedAt: row.lastIngestedAt,
    lagSeconds: row.lagSeconds,
  };
}

/** A fonte já está na configuração que o manager roda: a lista de agora foi aplicada, ou ela já vinha sendo lida. */
function applied(row: WazuhSourceRow, node: WazuhNodeState): boolean {
  return node === 'ok' || APPLIED_STATES.includes(row.state);
}

/** O marcador vale para a coleta de agora: o módulo leu algo da fonte desde o dia em que a coleta dela começou. */
function qualifies(row: WazuhSourceRow, marker: WazuhSourceMarker | null): marker is WazuhSourceMarker {
  if (marker === null) return false;
  const from = row.collectFrom?.getTime() ?? 0;
  // S3: quando o objeto foi lido. CloudWatch Logs: o horário do evento (o módulo só lê a partir do início da coleta).
  const at = marker.ingestedAt ?? marker.eventAt;
  return at !== null && at.getTime() >= from;
}

/** O que o sinal diz da fonte; null quando ela não está na lista, não foi aplicada ou não há sinal. */
export function sourceMarker(
  source: PlannedWazuhSource,
  context: SourceHealthContext,
): WazuhMarkerLookup | null {
  if (!source.outcome.included || context.node === 'aws_token_stale') return null;
  if (!applied(source.row, context.node) || context.progress === null) return null;
  return findWazuhMarker(context.progress, source.outcome.marker);
}

/**
 * As execuções do módulo no bucket da fonte, pelo registro do manager; null quando não se sabe (sem a parte `runs`, a
 * fonte do CloudWatch Logs, ou o bucket fora do trecho lido do registro).
 */
export function sourceRuns(
  source: PlannedWazuhSource,
  progress: WazuhProgress | null,
): WazuhRunProgress | null {
  const { outcome } = source;
  if (progress === null || !outcome.included || outcome.marker.method !== 's3') return null;
  const lookup = findWazuhRuns(progress, outcome.marker, source.accountId);
  return lookup.known ? lookup.run : null;
}

/**
 * A leitura da fonte termina com erro a cada execução, sem marcador novo: `WAZUH_FAILING_RUNS` passagens seguidas com
 * erro e nada lido desde o começo da primeira. A fonte que já estava assim segue assim enquanto o marcador não andar e
 * nenhuma passagem der certo, mesmo sem a contagem (a troca diária do registro do manager a recomeça).
 */
function failingRuns(
  source: PlannedWazuhSource,
  progress: WazuhProgress,
  marker: WazuhSourceMarker | null,
): boolean {
  const { row } = source;
  const readSince = (moment: Date): boolean =>
    marker?.ingestedAt != null && marker.ingestedAt.getTime() >= moment.getTime();
  const already =
    row.state === 'stalled' && row.stateCode === AWS_WAZUH_RUN_FAILING && !readSince(row.stateSince);
  const run = sourceRuns(source, progress);
  if (run === null) return already;
  if (
    run.failedRuns >= WAZUH_FAILING_RUNS &&
    run.firstFailedAt !== null &&
    !readSince(new Date(run.firstFailedAt))
  ) {
    return true;
  }
  const succeeded = run.lastSucceededAt !== null && new Date(run.lastSucceededAt) >= row.stateSince;
  return already && !succeeded;
}

/**
 * O estado e os horários que a fonte deve ter agora. `stalled` é o resultado da conferência da origem (`true`: há
 * objeto novo que o módulo não leu; `null`: não conferida), e só vale para as fontes contínuas. A leitura que termina
 * com erro a cada execução (`run_failing`, pelo registro do manager) vale mais que ela.
 */
export function deriveSourceHealth(
  source: PlannedWazuhSource,
  context: SourceHealthContext,
  stalled: boolean | null = null,
): WazuhSourceHealthValues {
  const { row, outcome } = source;
  const { node, progress } = context;
  if (!outcome.included) return { state: 'ingestion_error', stateCode: outcome.code, ...kept(row) };
  // Sem o token do Google, o manager não entra em papel nenhum: nada é lido, de fonte nenhuma.
  if (node === 'aws_token_stale') return { state: 'ingestion_error', stateCode: node, ...kept(row) };
  if (!applied(row, node)) {
    return node === 'wazuh_apply_failed'
      ? { state: 'ingestion_error', stateCode: node, ...kept(row) }
      : { state: 'configuring', stateCode: AWS_WAZUH_AWAITING_APPLY, ...kept(row) };
  }
  const lookup = progress === null ? null : findWazuhMarker(progress, outcome.marker);
  if (progress === null || lookup === null || !lookup.known) {
    // Sem saber o que o módulo leu, a fonte que já estava aplicada fica como está; a recém-aplicada espera os eventos.
    return APPLIED_STATES.includes(row.state)
      ? { state: row.state as AwsSourceState, stateCode: row.stateCode, ...kept(row) }
      : { state: 'waiting_events', stateCode: null, ...kept(row) };
  }
  const { marker } = lookup;
  const failing = failingRuns(source, progress, marker);
  const halted = stalled === true && CONTINUOUS_KINDS.includes(row.kind);
  const state = (collecting: boolean): Pick<WazuhSourceHealthValues, 'state' | 'stateCode'> =>
    failing
      ? { state: 'stalled', stateCode: AWS_WAZUH_RUN_FAILING }
      : halted
        ? { state: 'stalled', stateCode: AWS_WAZUH_NO_PROGRESS }
        : { state: collecting ? 'collecting' : 'waiting_events', stateCode: null };
  if (!qualifies(row, marker)) return { ...state(false), ...kept(row), lastSyncAt: progress.at };

  const eventAt = marker.eventAt ?? row.lastEventAt;
  // O CloudWatch Logs não guarda quando o módulo leu: vale o momento em que o nó viu o marcador andar.
  const ingestedAt =
    marker.ingestedAt ??
    (row.lastIngestedAt !== null && time(row.lastEventAt) === time(eventAt)
      ? row.lastIngestedAt
      : progress.at);
  const lagSeconds =
    eventAt === null
      ? row.lagSeconds
      : Math.max(0, Math.round((ingestedAt.getTime() - eventAt.getTime()) / 1000));
  return {
    ...state(true),
    lastSyncAt: progress.at,
    lastEventAt: eventAt,
    lastIngestedAt: ingestedAt,
    lagSeconds,
  };
}

/** O que a conferência da origem lista: os objetos da fonte numa pasta de dia, depois do último lido. */
export interface StallQuestion {
  /** O ID do cadastro da conta (para a sessão de leitura) e a região de partida do S3. */
  tenantId: string;
  cloudAccountId: string;
  accountId: string;
  homeRegion: string;
  bucket: string;
  /** As pastas de dia a olhar, a mais antiga primeiro, com o começo do nome dos objetos da fonte. */
  prefixes: string[];
  /** O último objeto que o módulo leu; null sem marcador. */
  afterKey: string | null;
  /** Só conta o objeto gravado antes disso. */
  olderThan: Date;
}

/** Quem pergunta à AWS se há objeto novo (o do worker, com a sessão de leitura da conta; um falso nos testes). */
export interface WazuhStallProbe {
  /** `true`: há objeto novo, de antes de `olderThan`, que o módulo não leu; `null`: não deu para conferir. */
  hasUnreadObjects(question: StallQuestion, signal: AbortSignal): Promise<boolean | null>;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const pad = (value: number): string => String(value).padStart(2, '0');
const dayFolder = (day: Date): string =>
  `${day.getUTCFullYear()}/${pad(day.getUTCMonth() + 1)}/${pad(day.getUTCDate())}/`;

/**
 * A pergunta da conferência de uma fonte contínua, ou null quando não é hora de conferir: a fonte não é contínua, não
 * está aplicada, o marcador não é conhecido, ou o módulo leu algo dela há menos de 2 horas.
 */
export function stallQuestion(
  source: PlannedWazuhSource,
  context: SourceHealthContext,
): StallQuestion | null {
  const { row, outcome } = source;
  if (!outcome.included || outcome.objects === null || !CONTINUOUS_KINDS.includes(row.kind)) return null;
  const lookup = sourceMarker(source, context);
  if (lookup === null || !lookup.known) return null;
  const now = context.now.getTime();
  const marker = qualifies(row, lookup.marker) ? lookup.marker : null;
  if (marker?.ingestedAt != null) {
    // Com marcador, conta de quando o módulo leu por último: uma leitura recente tira a fonte da parada.
    if (now - marker.ingestedAt.getTime() <= WAZUH_STALL_AFTER_MS) return null;
  } else if (row.state === 'waiting_events') {
    // Sem marcador, de quando a fonte passou a esperar os eventos.
    if (now - row.stateSince.getTime() <= WAZUH_STALL_AFTER_MS) return null;
  } else if (row.state !== 'stalled') {
    // Só a fonte que já esperava (ou já parada, conferida de novo para poder voltar).
    return null;
  }
  const listed = outcome.marker.method === 's3' ? outcome.marker.regions?.[0] : undefined;
  const region = marker?.region ?? listed ?? row.region;
  const chosen = region === 'global' ? source.homeRegion : region;
  const objects: WazuhObjectPrefix = outcome.objects;
  // Ontem e hoje, e nunca antes do dia em que a leitura começa: o início da coleta ou o ponto de retomada (o módulo não
  // lê o que é anterior a ele).
  const from = wazuhReadFrom(row)?.getTime() ?? 0;
  const days = [new Date(now - DAY_MS), new Date(now)].filter(
    (day) => Date.UTC(day.getUTCFullYear(), day.getUTCMonth(), day.getUTCDate()) >= from,
  );
  if (days.length === 0) return null;
  const head = objects.regionPrefix(chosen);
  return {
    tenantId: row.tenantId,
    cloudAccountId: row.cloudAccountId,
    accountId: source.accountId,
    homeRegion: source.homeRegion,
    bucket: objects.bucket,
    prefixes: days.map((day) => `${head}${dayFolder(day)}${objects.fileHead(chosen)}`),
    afterKey: marker?.lastKey ?? null,
    olderThan: new Date(now - WAZUH_STALL_OBJECT_AGE_MS),
  };
}

/**
 * A folga da virada do dia no ponto de retomada. A AWS entrega um objeto alguns minutos depois do horário do nome dele,
 * e cada região de uma trilha no ritmo dela: o objeto dos últimos minutos de um dia pode chegar depois que o módulo já
 * leu um do dia seguinte. Com a folga, a retomada nos primeiros 30 min do dia (UTC) recomeça do dia anterior.
 */
export const WAZUH_RESUME_MARGIN_MS = 30 * 60 * 1000;

/**
 * Por que o ponto de retomada é gravado: o manager vai subir ou reiniciar de qualquer jeito (a partida do nó, ou a lista
 * de agora diferente da aplicada), o módulo não tem marcador da fonte, ou o marcador mais avançado dela é anterior ao
 * que a fonte já leu.
 */
export type WazuhResumeReason = 'manager_restart' | 'marker_missing' | 'marker_behind';

export interface WazuhResume {
  /** O dia (UTC) de onde a leitura recomeça. */
  from: Date;
  reason: WazuhResumeReason;
}

const utcDay = (ms: number): Date => new Date(Math.floor(ms / DAY_MS) * DAY_MS);

/**
 * O dia de onde a leitura da fonte recomeçaria agora, ou null quando ele não é depois de onde ela já começa.
 *
 * É o dia (UTC) do último evento lido, com a folga da virada do dia, e só para a fonte que já leu algo (a que nunca leu
 * começa do início da coleta). Só anda para a frente: nunca antes do início da coleta nem do ponto já gravado (o de
 * uma autorização anterior incluído). Depende só do que a fonte já leu, nunca da data de hoje: com a leitura parada, o
 * dia pode virar quantas vezes for, e o resultado não muda.
 */
export function resumeDay(row: WazuhSourceRow, now: Date): Date | null {
  const read = row.lastEventAt ?? row.lastIngestedAt;
  if (read === null) return null;
  // Um horário de evento adiantado (o relógio de quem gravou o log) não passa de agora.
  const day = utcDay(Math.min(read.getTime(), now.getTime()) - WAZUH_RESUME_MARGIN_MS);
  const floor = Math.max(
    wazuhReadFrom(row)?.getTime() ?? Number.NEGATIVE_INFINITY,
    row.resumeFrom?.getTime() ?? Number.NEGATIVE_INFINITY,
  );
  return day.getTime() > floor ? day : null;
}

/** Com o nó no ar, só o marcador do módulo justifica mudar a lista (e reiniciar o manager). */
function markerReason(
  source: PlannedWazuhSource,
  context: SourceHealthContext,
  from: Date,
): WazuhResumeReason | null {
  const { outcome } = source;
  const lookup = sourceMarker(source, context);
  if (!outcome.included || lookup === null || !lookup.known || context.progress === null) return null;
  if (lookup.marker === null) return 'marker_missing';
  const { s3, cloudwatch } = context.progress;
  // Com a parte cortada, o marcador mais avançado da fonte pode ter ficado de fora dela.
  if ((outcome.marker.method === 's3' ? s3 : cloudwatch).truncated) return null;
  const newest = lookup.marker.newestEventAt;
  return newest !== null && newest.getTime() < from.getTime() ? 'marker_behind' : null;
}

/**
 * O ponto de retomada a gravar com o nó no ar, ou null quando ele fica como está (o caso de quase toda execução): o dia
 * de `resumeDay`, só quando o módulo não tem marcador da fonte ou o marcador mais avançado dela é anterior a esse dia.
 * Com o módulo guardando os marcadores, nunca há motivo, e a lista não muda.
 */
export function resumePoint(source: PlannedWazuhSource, context: SourceHealthContext): WazuhResume | null {
  if (!source.outcome.included) return null;
  const from = resumeDay(source.row, context.now);
  if (from === null) return null;
  const reason = markerReason(source, context, from);
  return reason === null ? null : { from, reason };
}

/**
 * O ponto de retomada a gravar quando o manager vai subir ou reiniciar de qualquer jeito (a partida do nó, ou a lista de
 * agora diferente da aplicada): o dia de `resumeDay` de toda fonte da lista que já leu algo, sem olhar marcador. Se o
 * volume do manager está lá, o módulo continua do maior entre o marcador dele e esse dia, e o que ele já tinha visto
 * antes desse dia já foi lido (nos grupos do CloudWatch Logs, com o limite do stream parado descrito no topo); se o
 * volume é novo, ele recomeça desse dia.
 */
export function restartResume(source: PlannedWazuhSource, now: Date): WazuhResume | null {
  if (!source.outcome.included) return null;
  const from = resumeDay(source.row, now);
  return from === null ? null : { from, reason: 'manager_restart' };
}

/** Contagens de uma execução (vão para o log do agendador; nenhum dado de cliente). */
export interface WazuhSourceHealthReport {
  /** Fontes da coleta (na lista ou fora dela). */
  sources: number;
  /** Fontes que mudaram de estado. */
  transitions: number;
  /** Fontes só com os horários atualizados. */
  refreshed: number;
  /** Conferências da origem feitas nesta execução. */
  stallChecks: number;
  /**
   * Fontes em que a leitura termina com erro a cada execução, sem marcador novo (`stalled`/`run_failing`), depois
   * desta execução: o número vai para o log do agendador a cada passagem, e a entrada de cada uma tem um aviso próprio.
   */
  failingRuns: number;
  /**
   * Fontes com o ponto de retomada gravado nesta execução (cada uma muda a lista do manager): antes de o manager subir
   * ou reiniciar (`WazuhSourceHealth.resumeBeforeRestart`, antes da geração) e por marcador perdido (`resumePoint`).
   */
  resumed: number;
}

/** O que a tarefa usa do logger (o pino do worker; um dublê nos testes). */
export interface WazuhSourceHealthLogger {
  warn(fields: object, message: string): void;
}

export interface WazuhSourceHealthOptions {
  audit?: AuditService;
  logger?: WazuhSourceHealthLogger;
  /** A conferência da origem; sem ela (o nó sem a sessão de leitura), nenhuma fonte é marcada como parada. */
  stallProbe?: WazuhStallProbe | null;
  checkEveryMs?: number;
  checksPerRun?: number;
}

const ERROR_STATES: readonly string[] = ['ingestion_error', 'stalled'];

/** A mudança de estado vai para a trilha do cliente: a primeira coleta, a entrada num erro ou na parada, e a saída. */
function audited(row: WazuhSourceRow, next: WazuhSourceHealthValues): boolean {
  if (ERROR_STATES.includes(next.state) || ERROR_STATES.includes(row.state)) return true;
  return next.state === 'collecting' && row.lastIngestedAt === null;
}

function sameHealth(row: WazuhSourceRow, next: WazuhSourceHealthValues): boolean {
  return (
    time(row.lastEventAt) === time(next.lastEventAt) &&
    time(row.lastIngestedAt) === time(next.lastIngestedAt) &&
    row.lagSeconds === next.lagSeconds
  );
}

/** Grava a saúde das fontes lidas pelo Wazuh (a segunda metade da tarefa `wazuh-config`). */
export class WazuhSourceHealth {
  private readonly audit: AuditService;
  private readonly logger: WazuhSourceHealthLogger | undefined;
  private readonly stallProbe: WazuhStallProbe | null;
  private readonly checkEveryMs: number;
  private readonly checksPerRun: number;
  /** A última conferência da origem de cada fonte (memória do worker: uma partida nova só confere de novo). */
  private readonly checks = new Map<string, { at: number; stalled: boolean | null }>();

  constructor(
    private readonly prisma: PrismaService,
    {
      audit = new AuditService(),
      logger,
      stallProbe = null,
      checkEveryMs = WAZUH_STALL_CHECK_EVERY_MS,
      checksPerRun = WAZUH_STALL_CHECKS_PER_RUN,
    }: WazuhSourceHealthOptions = {},
  ) {
    this.audit = audit;
    this.logger = logger;
    this.stallProbe = stallProbe;
    this.checkEveryMs = checkEveryMs;
    this.checksPerRun = checksPerRun;
  }

  /**
   * Quando o manager vai subir ou reiniciar de qualquer jeito (a tarefa `wazuh-config` decide, pelo sinal `applied`):
   * grava o ponto de retomada de cada fonte da lista que já leu algo (`restartResume`), antes de a tarefa calcular a
   * geração. Só o ponto, sem tocar no estado nem nos horários, e só se a fonte continua autorizada e com o ponto como foi
   * lido. Fica fora da trilha de auditoria: acontece em toda partida do nó e não muda o que o cliente vê. Devolve quantas
   * fontes mudaram (com alguma, a lista é outra).
   */
  async resumeBeforeRestart(
    sources: readonly PlannedWazuhSource[],
    now: Date,
    signal: AbortSignal,
  ): Promise<number> {
    let resumed = 0;
    for (const source of sources) {
      signal.throwIfAborted();
      const resume = restartResume(source, now);
      if (resume === null) continue;
      const { row } = source;
      const { count } = await this.prisma.forTenant(row.tenantId).awsSource.updateMany({
        where: { id: row.id, resumeFrom: row.resumeFrom, authorizedAt: { not: null }, revokedAt: null },
        data: { resumeFrom: resume.from },
      });
      resumed += count;
    }
    return resumed;
  }

  async apply(
    sources: readonly PlannedWazuhSource[],
    context: SourceHealthContext,
    signal: AbortSignal,
  ): Promise<WazuhSourceHealthReport> {
    const report: WazuhSourceHealthReport = {
      sources: sources.length,
      transitions: 0,
      refreshed: 0,
      stallChecks: 0,
      failingRuns: 0,
      resumed: 0,
    };
    /** As fontes em que só a última confirmação mudou, por cliente: uma gravação para todas. */
    const confirmed = new Map<string, string[]>();
    const known = new Set<string>();
    for (const source of sources) {
      signal.throwIfAborted();
      const { row } = source;
      known.add(row.id);
      const stalled = await this.stalled(source, context, report, signal);
      const next = deriveSourceHealth(source, context, stalled);
      // Pela linha como foi lida: o último evento de antes desta gravação é o que diz de onde recomeçar.
      const resume = resumePoint(source, context);
      const sameState = row.state === next.state && row.stateCode === next.stateCode;
      const failing = next.stateCode === AWS_WAZUH_RUN_FAILING;
      if (sameState && sameHealth(row, next) && resume === null) {
        if (failing) report.failingRuns += 1;
        if (time(row.lastSyncAt) !== time(next.lastSyncAt)) {
          confirmed.set(row.tenantId, [...(confirmed.get(row.tenantId) ?? []), row.id]);
        }
        continue;
      }
      if (!(await this.record(row, next, resume, context.now))) continue;
      if (failing) report.failingRuns += 1;
      if (resume !== null) report.resumed += 1;
      if (!sameState) report.transitions += 1;
      else if (!sameHealth(row, next) || time(row.lastSyncAt) !== time(next.lastSyncAt))
        report.refreshed += 1;
      if (failing && !sameState) {
        // Sem nome de cliente, de conta nem de bucket: a fonte (o ID interno), o tipo e a contagem. A trilha do cliente
        // recebe a mudança de estado (record).
        const run = sourceRuns(source, context.progress);
        this.logger?.warn(
          {
            sourceId: row.id,
            kind: row.kind,
            failedRuns: run?.failedRuns ?? null,
            exitCode: run?.lastExitCode ?? null,
          },
          'fonte da AWS: a leitura do Wazuh termina com erro a cada execução, sem marcador novo (relê o mesmo trecho)',
        );
      }
    }
    const syncedAt = context.progress?.at ?? null;
    if (syncedAt !== null) {
      for (const [tenantId, ids] of confirmed) {
        signal.throwIfAborted();
        const { count } = await this.prisma.forTenant(tenantId).awsSource.updateMany({
          // Só a fonte que continua autorizada; a revogada no meio fica como está.
          where: { id: { in: ids }, authorizedAt: { not: null }, revokedAt: null },
          data: { lastSyncAt: syncedAt },
        });
        report.refreshed += count;
      }
    }
    // A fonte que saiu da coleta (revogada, a conta desativada) não guarda conferência.
    for (const id of this.checks.keys()) if (!known.has(id)) this.checks.delete(id);
    return report;
  }

  /** O resultado da conferência da origem de uma fonte contínua: a de agora, a guardada, ou null. */
  private async stalled(
    source: PlannedWazuhSource,
    context: SourceHealthContext,
    report: WazuhSourceHealthReport,
    signal: AbortSignal,
  ): Promise<boolean | null> {
    const { id } = source.row;
    const question = this.stallProbe === null ? null : stallQuestion(source, context);
    if (question === null || this.stallProbe === null) {
      // Não é hora de conferir (o módulo leu algo, ou a fonte saiu da espera): a conferência anterior não vale mais.
      this.checks.delete(id);
      return null;
    }
    const last = this.checks.get(id);
    const now = context.now.getTime();
    if (last !== undefined && now - last.at < this.checkEveryMs) return last.stalled;
    // Além do teto da execução, vale o que já se sabia; a próxima execução confere.
    if (report.stallChecks >= this.checksPerRun) return last?.stalled ?? null;
    report.stallChecks += 1;
    let stalled: boolean | null;
    try {
      stalled = await this.stallProbe.hasUnreadObjects(question, signal);
    } catch (error) {
      if (signal.aborted) throw error;
      // A AWS não respondeu, ou a sessão caiu: não se sabe. A conferência da conexão é quem mostra esse problema.
      stalled = null;
    }
    this.checks.set(id, { at: now, stalled });
    return stalled;
  }

  /**
   * Grava o estado e os horários novos de uma fonte e, com ele, o ponto de retomada, se ela ainda for a lida (outra
   * execução, uma revogação ou a descoberta no meio descartam a gravação), com a auditoria na trilha do cliente quando a
   * mudança importa. O ponto de retomada vai na mesma gravação dos horários: o último evento de antes dela é o que o
   * calcula, e o de depois já pode ser o da leitura que voltou no tempo.
   */
  private record(
    row: WazuhSourceRow,
    next: WazuhSourceHealthValues,
    resume: WazuhResume | null,
    now: Date,
  ): Promise<boolean> {
    const changed = row.state !== next.state || row.stateCode !== next.stateCode;
    // A retomada por marcador perdido explica um dia de eventos relidos: fica na trilha (a de antes de o manager subir ou
    // reiniciar, que nem passa por aqui, não).
    const lost = resume !== null;
    const day = (date: Date | null): string | null => date?.toISOString().slice(0, 10) ?? null;
    return this.prisma.$transaction(async (tx) => {
      const db = scopeToTenant(tx, row.tenantId);
      const { count } = await db.awsSource.updateMany({
        where: {
          id: row.id,
          state: row.state,
          stateCode: row.stateCode,
          authorizedAt: { not: null },
          revokedAt: null,
        },
        data: {
          state: next.state,
          stateCode: next.stateCode,
          ...(changed && { stateSince: now }),
          lastSyncAt: next.lastSyncAt,
          lastEventAt: next.lastEventAt,
          lastIngestedAt: next.lastIngestedAt,
          lagSeconds: next.lagSeconds,
          ...(resume !== null && { resumeFrom: resume.from }),
        },
      });
      if (count === 0) return false;
      if ((changed && audited(row, next)) || lost) {
        const identity = { sourceId: row.id, kind: row.kind, region: row.region };
        await this.audit.write(tx, {
          actor: { type: 'system', tenantId: row.tenantId },
          action: 'cloud_account.aws_source_collection',
          outcome: 'success',
          resourceType: 'cloud_account',
          resourceId: row.cloudAccountId,
          before: {
            ...identity,
            state: row.state,
            stateCode: row.stateCode,
            ...(lost && { resumeFrom: day(row.resumeFrom) }),
          },
          after: {
            ...identity,
            state: next.state,
            stateCode: next.stateCode,
            ...(lost && { resumeFrom: day(resume.from), resumeReason: resume.reason }),
          },
        });
      }
      return true;
    });
  }
}
