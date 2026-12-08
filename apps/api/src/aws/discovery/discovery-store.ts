import {
  AWS_MAX_AUTHORIZED_LOG_GROUPS,
  AWS_MAX_AUTHORIZED_S3_SOURCES,
  AWS_MAX_PASSTHROUGH_LOG_GROUPS,
  AWS_MAX_SOURCES_PER_ACCOUNT,
  AWS_SOURCE_KIND_INFO,
  type AwsLogGroupCategory,
  awsLogGroupReader,
  type AwsSourceDetails,
  type AwsSourceFeatures,
  type AwsSourceKind,
  type AwsSourcePermission,
  type AwsSourceState,
  awsSourceDetailsSchema,
  awsSourceIdleState,
  awsSourceReadByDefault,
  isAwsSourcePermissionDetail,
  isAwsSourceRegion,
} from '@verax/shared';
import type { Prisma } from '../../generated/prisma/client.js';
import {
  isAuthorizedRow,
  SOURCE_SELECT,
  type SourceRow,
  sourceDetails,
} from '../onboarding/onboarding-view.js';
import type { DiscoveredSource } from './catalogue.js';
import { scopeKey } from './discovery.js';

/**
 * A gravação do que a descoberta viu nas fontes da conta (`AwsSource`, `origin = discovered`), na transação da tarefa e
 * pelo escopo do cliente da conta. As linhas dos buckets cadastrados (`legacy`) não são tocadas aqui: elas espelham o
 * cadastro (`onboarding/legacy-sources.ts`).
 *
 * - **Fonte nova:** entra `available`, `needs_permission` ou `unavailable`, pelo que foi visto; a que a regra da leitura
 *   por padrão aceita (`awsSourceReadByDefault`: existe, o papel lê, não é ruído, não repete outra leitura e não pesa no
 *   Wazuh) já entra lida (decisão de 04/12/2026), sem o cliente autorizar uma a uma.
 * - **Leitura por padrão:** vale também para a fonte já conhecida que nunca foi lida nem tirada da leitura (a de antes
 *   desta regra, a que ganhou a permissão numa atualização da pilha). A fonte que o cliente tirou da leitura (revogada)
 *   nunca volta sozinha. Cabe nos mesmos tetos da autorização pelo painel (`AWS_MAX_AUTHORIZED_S3_SOURCES` e os dos
 *   grupos de logs, por leitor), ocupados pela ordem de valor para a segurança (`readPriority`: a trilha antes do banco,
 *   o log do WAF antes do da Lambda), e não pela ordem alfabética da listagem: a que não couber fica disponível, para o
 *   cliente escolher. Ela começa como a autorizada pelo painel (`authorized`, `awaiting_collector`, a coleta a partir de
 *   hoje), com `authorizedBy` vazio: quem a pôs na leitura foi o sistema, e a trilha guarda a lista
 *   (`cloud_account.aws_source_read_by_default`).
 * - **Fonte já conhecida, sem autorização:** os dados e o estado acompanham o que foi visto agora.
 * - **Fonte autorizada:** os dados acompanham; o estado só muda de forma declarada. Sem a permissão, vira
 *   `permission_error`; com a permissão de volta, `authorized`; se o destino dela deixou de ser lido (o log foi para o
 *   Firehose, o serviço foi desligado), `source_missing` com o motivo. A autorização (quem, quando, a partir de quando)
 *   nunca é mexida.
 * - **Fonte que sumiu**, só nos escopos que a descoberta leu por inteiro: a autorizada vira `source_missing`; a revogada
 *   fica revogada, com a data do sumiço; a que nunca foi autorizada sai da lista.
 * - **Fonte revogada:** fica revogada (os dados acompanham).
 * - **Grupo de logs que troca de leitor** (a categoria mudou, e com ela o peso): a saúde gravada pelo leitor de antes não
 *   vale mais, e ele volta a esperar o coletor (`readerHandoff`).
 *
 * A sondagem que não terminou (`probe_failed`) não apaga uma permissão já conhecida.
 *
 * O "Tentar de novo" de uma fonte (`applySourceReading`) grava a releitura dela com as mesmas regras de uma fonte já
 * conhecida (`knownChange`), numa linha só, com a leitura por padrão também: a fonte nunca decidida que passou a poder
 * ser lida (a SCP corrigida, a chave KMS liberada) entra na leitura ali mesmo, sem esperar a descoberta seguinte. O que
 * some ou aparece continua sendo só da descoberta.
 */

export interface ApplyReport {
  created: number;
  updated: number;
  /** Autorizadas que sumiram (ou cujo destino deixou de ser lido). */
  missing: number;
  /** Autorizadas que voltaram a aparecer. */
  reappeared: number;
  /** Nunca autorizadas que sumiram: saíram da lista. */
  removed: number;
  /** Fora do contrato (detalhes, região, tamanho do identificador): ficaram de fora. */
  invalid: number;
  /** Além do teto de fontes por conta. */
  overLimit: number;
  /** Passaram a ser lidas por padrão (novas, ou conhecidas e nunca decididas pelo cliente). */
  readByDefault: number;
  /** Ficaram fora da leitura por padrão só pelos tetos de fontes lidas da conta. */
  readLimit: number;
}

/**
 * Uma fonte que passou a ser lida por padrão, como a trilha a guarda. A lista cabe no registro da trilha (o estado
 * acima de 16 KB vira só o tamanho, `MAX_STATE_BYTES`): no máximo `READ_BY_DEFAULT_AUDIT_MAX` fontes e
 * `READ_BY_DEFAULT_AUDIT_BYTES` de texto; o total fica sempre no `count`.
 */
export interface ReadByDefaultEntry {
  kind: AwsSourceKind;
  region: string;
  resourceId: string;
}
export const READ_BY_DEFAULT_AUDIT_MAX = 200;
export const READ_BY_DEFAULT_AUDIT_BYTES = 12 * 1024;

/** O dia de hoje em UTC, para a coluna `DATE`: a coleta da fonte lida por padrão começa no dia em que ela entrou. */
function utcDay(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}

/** A leitura por padrão: como a autorização pelo painel, sem quem autorizou (o sistema). */
function readByDefaultData(now: Date) {
  return {
    authorizedAt: now,
    authorizedBy: null,
    revokedAt: null,
    collectFrom: utcDay(now),
    state: 'authorized',
    stateCode: 'awaiting_collector',
    stateSince: now,
  } as const;
}

/**
 * Quanto ainda cabe de fontes lidas na conta: as de bucket e os grupos de logs de cada leitor. Também é o que decide quem
 * volta à leitura com uma região devolvida (`cloud-accounts/aws-regions.service.ts`).
 */
export interface ReadRoom {
  s3: number;
  wazuh: number;
  passthrough: number;
}

export async function readRoom(
  db: Prisma.TransactionClient,
  cloudAccountId: string,
  features: Readonly<AwsSourceFeatures> | undefined,
): Promise<ReadRoom> {
  const authorized = { cloudAccountId, authorizedAt: { not: null }, revokedAt: null } as const;
  const [buckets, groups] = await Promise.all([
    db.awsSource.count({ where: { ...authorized, method: 's3' } }),
    db.awsSource.findMany({ where: { ...authorized, method: 'cloudwatch' }, select: { details: true } }),
  ]);
  const wazuh = groups.filter(
    (group) => awsLogGroupReader(sourceDetails(group.details), features) === 'wazuh',
  ).length;
  return {
    s3: AWS_MAX_AUTHORIZED_S3_SOURCES - buckets,
    wazuh: AWS_MAX_AUTHORIZED_LOG_GROUPS - wazuh,
    passthrough: AWS_MAX_PASSTHROUGH_LOG_GROUPS - (groups.length - wazuh),
  };
}

/** Reserva o lugar da fonte nos tetos; false quando não cabe. A fonte lida por API não tem teto. */
export function takeRoom(
  room: ReadRoom,
  kind: AwsSourceKind,
  details: AwsSourceDetails,
  features: Readonly<AwsSourceFeatures> | undefined,
): boolean {
  const { method } = AWS_SOURCE_KIND_INFO[kind];
  if (method === 'api') return true;
  const key: keyof ReadRoom = method === 's3' ? 's3' : awsLogGroupReader(details, features);
  if (room[key] <= 0) return false;
  room[key] -= 1;
  return true;
}

/**
 * A ordem em que a leitura por padrão ocupa os tetos: a fonte de mais valor para a segurança antes. Cada leitor tem o
 * teto dele, então a ordem só pesa dentro de cada um: no Wazuh, a trilha antes dos bancos e do EKS; no leitor de
 * passagem, o log do WAF, os flow logs, a API e o DNS antes dos logs de aplicação, e a Lambda e o Amplify (um grupo por
 * função ou app, às centenas) no fim. Sem isso, a ordem seria a alfabética da listagem, e `/aws/lambda/…` ocuparia o
 * teto antes de `aws-waf-logs-…`.
 */
const READ_PRIORITY_CATEGORIES: readonly AwsLogGroupCategory[] = [
  'cloudtrail',
  'rds',
  'eks',
  'waf',
  'vpc_flow_logs',
  'api_gateway',
  'route53',
  'containers',
  'other',
  'lambda',
  'amplify',
  'metrics',
  'codebuild',
];
/** Nos buckets (um teto só): a trilha e o export do GuardDuty antes dos outros. */
const READ_PRIORITY_KINDS: readonly AwsSourceKind[] = ['cloudtrail', 'guardduty_export'];

export function readPriority(source: Pick<DiscoveredSource, 'kind' | 'details'>): number {
  const rank = <T>(list: readonly T[], item: T | undefined): number => {
    const index = item === undefined ? -1 : list.indexOf(item);
    return index < 0 ? list.length : index;
  };
  return source.kind === 'cloudwatch_log_group'
    ? rank(READ_PRIORITY_CATEGORIES, source.details.category)
    : rank(READ_PRIORITY_KINDS, source.kind);
}

const keyOf = (source: Pick<SourceRow, 'kind' | 'region' | 'resourceId'>): string =>
  `${source.kind}|${source.region}|${source.resourceId}`;

interface Seen {
  permission: string;
  permissionDetail: string | null;
  availability: DiscoveredSource['availability'];
  kind: DiscoveredSource['kind'];
}

/**
 * O estado de uma fonte já conhecida depois de uma leitura (a descoberta ou a sondagem pedida no painel); null quando
 * ele fica como está.
 */
export function nextSourceState(
  row: Pick<SourceRow, 'state' | 'stateCode' | 'authorizedAt' | 'revokedAt'>,
  seen: Seen,
  features?: Readonly<AwsSourceFeatures>,
): { state: AwsSourceState; stateCode: string | null } | null {
  if (row.revokedAt !== null) return null;
  const changed = (state: AwsSourceState, stateCode: string | null) =>
    state === row.state && stateCode === row.stateCode ? null : { state, stateCode };
  if (!isAuthorizedRow(row)) {
    const idle = awsSourceIdleState(
      seen.kind,
      seen.availability,
      seen.permission as 'granted' | 'missing' | 'unknown',
      features,
    );
    return changed(idle.state, idle.stateCode);
  }
  // Autorizada: o destino que deixou de ser lido é uma fonte que sumiu, com o motivo.
  if (seen.availability !== 'available') return changed('source_missing', seen.availability);
  if (seen.permission === 'missing') return changed('permission_error', seen.permissionDetail);
  if (row.state === 'source_missing' || (row.state === 'permission_error' && seen.permission === 'granted')) {
    return changed('authorized', 'awaiting_collector');
  }
  return null;
}

/** A sondagem decidiu algo (concedida, faltando, ou sem conferir por um motivo que não é a falha dela)? */
function probed(source: Pick<DiscoveredSource, 'permission' | 'permissionDetail'>): boolean {
  return (
    source.permission !== 'unknown' ||
    (source.permissionDetail !== null && source.permissionDetail !== 'probe_failed')
  );
}

type ValidatedSource = DiscoveredSource & { detailsJson: Prisma.InputJsonObject };

/** O que a fonte vista vale para o banco, ou null fora do contrato. */
function validated(source: DiscoveredSource): ValidatedSource | null {
  if (source.resourceId.length === 0 || source.resourceId.length > 512) return null;
  if (!isAwsSourceRegion(source.region)) return null;
  if (source.permissionDetail !== null && !isAwsSourcePermissionDetail(source.permissionDetail)) return null;
  const details = awsSourceDetailsSchema.safeParse(source.details);
  if (!details.success) return null;
  return {
    ...source,
    name: source.name.slice(0, 512),
    details: details.data,
    detailsJson: details.data,
  };
}

/** Os campos que a descoberta descreve, para comparar o visto com o gravado. */
function described(source: {
  name: string;
  details: unknown;
  availability: string;
  loggingState: string | null;
  notes: readonly string[];
  permission: string;
  permissionDetail: string | null;
}): string {
  return JSON.stringify([
    source.name,
    stable(source.details),
    source.availability,
    source.loggingState,
    [...source.notes].sort(),
    source.permission,
    source.permissionDetail,
  ]);
}

/** O JSON com as chaves em ordem: o Postgres devolve o JSONB em outra ordem que a gravada. */
function stable(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stable);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, item]) => [key, stable(item)]),
  );
}

/** Os estados que o leitor de um grupo de logs grava (a saúde da coleta), e que só valem para aquele leitor. */
const READER_STATES: readonly string[] = [
  'configuring',
  'waiting_events',
  'collecting',
  'stalled',
  'ingestion_error',
];

/**
 * O grupo de logs autorizado que trocou de leitor (a categoria mudou: a trilha ou o flow log deixou de gravar nele, ou
 * passou a gravar): a saúde que o leitor de antes gravou não vale mais, e ele volta a esperar o coletor novo (o Wazuh do
 * nó ou o de passagem do worker, `awsLogGroupReader`). Null quando nada muda.
 */
function readerHandoff(
  row: SourceRow,
  source: ValidatedSource,
  features: Readonly<AwsSourceFeatures> | undefined,
): { state: AwsSourceState; stateCode: string | null } | null {
  if (source.kind !== 'cloudwatch_log_group' || !isAuthorizedRow(row) || !READER_STATES.includes(row.state)) {
    return null;
  }
  const before = awsLogGroupReader(sourceDetails(row.details), features);
  return before === awsLogGroupReader(source.details, features)
    ? null
    : { state: 'authorized', stateCode: 'awaiting_collector' };
}

interface KnownChange {
  /** Nada do que a leitura descreve mudou, nem o estado. */
  same: boolean;
  /** A sondagem decidiu algo agora: a data da conferência da permissão anda. */
  checked: boolean;
  /** O estado novo; null quando fica como está. */
  next: { state: AwsSourceState; stateCode: string | null } | null;
  /** O que gravar na linha quando algo mudou. */
  data: Prisma.AwsSourceUncheckedUpdateInput;
}

/** A permissão de uma fonte já conhecida depois da leitura: a sondagem que não terminou não apaga a que já se sabia. */
function seenPermission(
  row: Pick<SourceRow, 'permission' | 'permissionDetail'>,
  source: Pick<DiscoveredSource, 'permission' | 'permissionDetail'>,
): { keep: boolean; permission: AwsSourcePermission; permissionDetail: string | null } {
  const keep = source.permissionDetail === 'probe_failed' && row.permission !== 'unknown';
  return keep
    ? { keep, permission: row.permission as AwsSourcePermission, permissionDetail: row.permissionDetail }
    : { keep, permission: source.permission, permissionDetail: source.permissionDetail };
}

/** O que muda numa fonte já conhecida com o que foi visto dela agora (na descoberta, ou na releitura dela). */
function knownChange(
  row: SourceRow,
  source: ValidatedSource,
  now: Date,
  features: Readonly<AwsSourceFeatures> | undefined,
): KnownChange {
  const { keep: keepPermission, permission, permissionDetail } = seenPermission(row, source);
  const next =
    nextSourceState(
      row,
      { kind: source.kind, availability: source.availability, permission, permissionDetail },
      features,
    ) ?? readerHandoff(row, source, features);
  const same =
    described({ ...source, permission, permissionDetail }) === described(row) &&
    next === null &&
    row.missingSince === null;
  const checked = !keepPermission && probed(source);
  return {
    same,
    checked,
    next,
    data: {
      name: source.name,
      details: source.detailsJson,
      availability: source.availability,
      loggingState: source.loggingState,
      notes: source.notes,
      permission,
      permissionDetail,
      ...(checked && { permissionCheckedAt: now }),
      lastSeenAt: now,
      // A fonte cujo destino deixou de ser lido conta como sumida desde agora; a que voltou, não mais.
      missingSince: next?.state === 'source_missing' ? (row.missingSince ?? now) : null,
      ...(next !== null && { state: next.state, stateCode: next.stateCode, stateSince: now }),
    },
  };
}

/**
 * Grava numa fonte já conhecida o que a releitura dela viu agora (o "Tentar de novo" do painel) e desfaz o pedido: os
 * dados, a permissão e o estado, pelas mesmas regras da descoberta, e a leitura por padrão da fonte nunca decidida
 * (`read_by_default`: quem chama grava a trilha). `db` é o cliente do banco no escopo do cliente da conta, numa
 * transação. A leitura fora do contrato, ou de outra fonte, só desfaz o pedido.
 */
export async function applySourceReading(
  db: Prisma.TransactionClient,
  row: SourceRow,
  candidate: DiscoveredSource,
  now: Date,
  features?: Readonly<AwsSourceFeatures>,
): Promise<'updated' | 'unchanged' | 'invalid' | 'read_by_default'> {
  const source = validated(candidate);
  if (source === null || keyOf(source) !== keyOf(row)) {
    await db.awsSource.update({
      where: { id: row.id },
      data: { probeRequestedAt: null },
      select: { id: true },
    });
    return 'invalid';
  }
  const change = knownChange(row, source, now, features);
  // Nunca lida nem tirada da leitura pelo cliente, e agora com a permissão: entra na leitura, se couber nos tetos.
  if (
    row.authorizedAt === null &&
    row.revokedAt === null &&
    awsSourceReadByDefault(
      { ...source, permission: change.data.permission as AwsSourcePermission },
      features,
    ) &&
    takeRoom(await readRoom(db, row.cloudAccountId, features), source.kind, source.details, features)
  ) {
    await db.awsSource.update({
      where: { id: row.id },
      data: { ...change.data, missingSince: null, probeRequestedAt: null, ...readByDefaultData(now) },
      select: { id: true },
    });
    return 'read_by_default';
  }
  await db.awsSource.update({
    where: { id: row.id },
    data: change.same
      ? { probeRequestedAt: null, lastSeenAt: now, ...(change.checked && { permissionCheckedAt: now }) }
      : { ...change.data, probeRequestedAt: null },
    select: { id: true },
  });
  return change.same ? 'unchanged' : 'updated';
}

export interface ApplyInput {
  tenantId: string;
  cloudAccountId: string;
  sources: readonly DiscoveredSource[];
  /** Os escopos (`tipo:região`) lidos por inteiro. */
  covered: readonly string[];
  now: Date;
  /** O que o nó tem ligado; sem informar, nada. */
  features?: Readonly<AwsSourceFeatures>;
}

/** Grava o resultado de uma descoberta. `db` é o cliente do banco no escopo do cliente da conta, numa transação. */
export async function applyDiscovery(
  db: Prisma.TransactionClient,
  input: ApplyInput,
): Promise<ApplyReport & { readByDefaultSources: ReadByDefaultEntry[] }> {
  const { now, cloudAccountId, features } = input;
  const report: ApplyReport = {
    created: 0,
    updated: 0,
    missing: 0,
    reappeared: 0,
    removed: 0,
    invalid: 0,
    overLimit: 0,
    readByDefault: 0,
    readLimit: 0,
  };
  const rows = await db.awsSource.findMany({
    where: { cloudAccountId, origin: 'discovered' },
    select: SOURCE_SELECT,
  });
  const known = new Map(rows.map((row) => [keyOf(row), row]));
  const total = await db.awsSource.count({ where: { cloudAccountId } });
  let room = Math.max(0, AWS_MAX_SOURCES_PER_ACCOUNT - total);

  // Os grupos de logs por último: são os que podem estourar o teto, e as outras fontes entram antes.
  const ordered = [...input.sources]
    .sort((a, b) => Number(a.kind === 'cloudwatch_log_group') - Number(b.kind === 'cloudwatch_log_group'))
    .map((candidate) => validated(candidate));
  const reads = chooseReadByDefault(
    ordered,
    known,
    room,
    await readRoom(db, cloudAccountId, features),
    features,
  );
  report.readByDefault = reads.keys.size;
  report.readLimit = reads.outsideLimits;

  const seenKeys = new Set<string>();
  const creates: Prisma.AwsSourceCreateManyInput[] = [];
  const unchangedProbed: string[] = [];
  const unchanged: string[] = [];
  for (const source of ordered) {
    if (source === null) {
      report.invalid += 1;
      continue;
    }
    const key = keyOf(source);
    if (seenKeys.has(key)) continue;
    const info = AWS_SOURCE_KIND_INFO[source.kind];
    const row = known.get(key);
    if (row === undefined) {
      if (room === 0) {
        report.overLimit += 1;
        continue;
      }
      room -= 1;
      seenKeys.add(key);
      const idle = awsSourceIdleState(source.kind, source.availability, source.permission, features);
      const read = reads.keys.has(key);
      creates.push({
        tenantId: input.tenantId,
        cloudAccountId,
        kind: source.kind,
        region: source.region,
        resourceId: source.resourceId,
        name: source.name,
        details: source.detailsJson,
        method: info.method,
        availability: source.availability,
        loggingState: source.loggingState,
        permission: source.permission,
        permissionDetail: source.permissionDetail,
        permissionCheckedAt: probed(source) ? now : null,
        sensitive: info.sensitive,
        notes: source.notes,
        origin: 'discovered',
        firstSeenAt: now,
        lastSeenAt: now,
        state: idle.state,
        stateCode: idle.stateCode,
        stateSince: now,
        ...(read && readByDefaultData(now)),
      });
      continue;
    }
    seenKeys.add(key);
    const change = knownChange(row, source, now, features);
    // Nunca lida nem tirada da leitura pelo cliente: entra na leitura por padrão (também sem nada mudado na fonte).
    if (reads.keys.has(key)) {
      report.updated += 1;
      await db.awsSource.update({
        where: { id: row.id },
        data: { ...change.data, missingSince: null, ...readByDefaultData(now) },
        select: { id: true },
      });
      continue;
    }
    if (change.same) {
      (change.checked ? unchangedProbed : unchanged).push(row.id);
      continue;
    }
    if (change.next !== null && isAuthorizedRow(row)) {
      if (change.next.state === 'source_missing') report.missing += 1;
      else if (row.state === 'source_missing') report.reappeared += 1;
    }
    report.updated += 1;
    await db.awsSource.update({ where: { id: row.id }, data: change.data, select: { id: true } });
  }

  if (creates.length > 0) {
    const { count } = await db.awsSource.createMany({ data: creates, skipDuplicates: true });
    report.created = count;
  }
  if (unchanged.length > 0) {
    await db.awsSource.updateMany({ where: { id: { in: unchanged } }, data: { lastSeenAt: now } });
  }
  if (unchangedProbed.length > 0) {
    await db.awsSource.updateMany({
      where: { id: { in: unchangedProbed } },
      data: { lastSeenAt: now, permissionCheckedAt: now },
    });
  }

  // O que não apareceu, só nos escopos lidos por inteiro.
  const covered = new Set(input.covered);
  const gone = rows.filter(
    (row) =>
      !seenKeys.has(keyOf(row)) && covered.has(scopeKey(row.kind as DiscoveredSource['kind'], row.region)),
  );
  const forgotten: string[] = [];
  for (const row of gone) {
    if (isAuthorizedRow(row)) {
      if (row.state === 'source_missing') continue;
      report.missing += 1;
      await db.awsSource.update({
        where: { id: row.id },
        data: {
          state: 'source_missing',
          stateCode: 'not_found',
          stateSince: now,
          missingSince: row.missingSince ?? now,
        },
        select: { id: true },
      });
    } else if (row.revokedAt !== null) {
      if (row.missingSince === null) {
        await db.awsSource.update({
          where: { id: row.id },
          data: { missingSince: now },
          select: { id: true },
        });
      }
    } else forgotten.push(row.id);
  }
  if (forgotten.length > 0) {
    const { count } = await db.awsSource.deleteMany({
      // A condição repete a regra no banco: uma autorização que entrou no meio não é apagada.
      where: { id: { in: forgotten }, authorizedAt: null },
    });
    report.removed = count;
  }
  return { ...report, readByDefaultSources: reads.entries };
}

/**
 * Quem entra na leitura por padrão nesta descoberta, antes de gravar: as fontes novas que cabem na conta e as conhecidas
 * que ninguém decidiu, que a regra aceita (`awsSourceReadByDefault`), ocupando os tetos pela ordem de valor para a
 * segurança (`readPriority`; no empate, a da descoberta). O que a regra aceita e não cabe é contado (`outsideLimits`).
 */
function chooseReadByDefault(
  sources: readonly (ValidatedSource | null)[],
  known: ReadonlyMap<string, SourceRow>,
  accountRoom: number,
  slots: ReadRoom,
  features: Readonly<AwsSourceFeatures> | undefined,
): { keys: Set<string>; entries: ReadByDefaultEntry[]; outsideLimits: number } {
  const candidates: ValidatedSource[] = [];
  const seen = new Set<string>();
  let room = accountRoom;
  for (const source of sources) {
    if (source === null) continue;
    const key = keyOf(source);
    if (seen.has(key)) continue;
    const row = known.get(key);
    // A fonte nova além do teto de fontes da conta nem é gravada (como no laço da gravação).
    if (row === undefined && room === 0) continue;
    seen.add(key);
    if (row === undefined) room -= 1;
    else if (row.authorizedAt !== null || row.revokedAt !== null) continue;
    const permission = row === undefined ? source.permission : seenPermission(row, source).permission;
    if (awsSourceReadByDefault({ ...source, permission }, features)) candidates.push(source);
  }
  const keys = new Set<string>();
  const entries: ReadByDefaultEntry[] = [];
  let bytes = 0;
  let outsideLimits = 0;
  for (const source of candidates.sort((a, b) => readPriority(a) - readPriority(b))) {
    if (!takeRoom(slots, source.kind, source.details, features)) {
      outsideLimits += 1;
      continue;
    }
    keys.add(keyOf(source));
    const entry = { kind: source.kind, region: source.region, resourceId: source.resourceId };
    const size = Buffer.byteLength(JSON.stringify(entry), 'utf8') + 1;
    if (entries.length < READ_BY_DEFAULT_AUDIT_MAX && bytes + size <= READ_BY_DEFAULT_AUDIT_BYTES) {
      entries.push(entry);
      bytes += size;
    }
  }
  return { keys, entries, outsideLimits };
}
