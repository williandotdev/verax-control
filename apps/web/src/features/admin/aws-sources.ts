import {
  AWS_MAX_AUTHORIZED_LOG_GROUPS,
  AWS_MAX_AUTHORIZED_S3_SOURCES,
  AWS_MAX_PASSTHROUGH_LOG_GROUPS,
  AWS_SOURCE_KIND_INFO,
  AWS_SOURCE_KINDS,
  awsLogGroupReader,
  type AwsOnboarding,
  type AwsOnboardingCheck,
  type AwsSource,
  awsSourceDefaultOutReason,
  type AwsSourceDefaultOutReason,
  type AwsSourceKind,
  isAwsSourceRegionExcluded,
} from '@verax/shared';

/**
 * As fontes de log de uma conta AWS como a tela as organiza. Só regras de leitura do que a API mandou (o contrato de
 * `packages/shared/src/aws-onboarding.ts`): a tela nunca decide sozinha que uma fonte está autorizada ou coletando.
 */

/**
 * O `id` da linha de uma fonte em "Fontes autorizadas": é para onde as conferências da conexão apontam a fonte que as
 * deixa pendentes ou com falha (`sourceIds`).
 */
export function awsAuthorizedSourceAnchor(sourceId: string): string {
  return `aws-autorizada-${sourceId}`;
}

/** A autorização da fonte está valendo (autorizada e não retirada)? */
export function isAuthorizedSource(source: Pick<AwsSource, 'authorization'>): boolean {
  return source.authorization.authorizedAt !== null && source.authorization.revokedAt === null;
}

/**
 * A fonte entrou na leitura por padrão (a descoberta a pôs lá, sem ninguém autorizar), e não pelo "Ler" de alguém? A
 * linha do cadastro manual também não tem quem autorizou, e não conta.
 */
export function isReadByDefault(source: Pick<AwsSource, 'origin' | 'authorization'>): boolean {
  return (
    source.origin === 'discovered' &&
    source.authorization.authorizedAt !== null &&
    source.authorization.authorizedBy === null
  );
}

/**
 * O grupo do CloudWatch Logs é lido de passagem pelo worker, e não pelo Wazuh do nó? Só a categoria que o leitor de
 * passagem desta versão já lê (`AWS_PASSTHROUGH_LOG_GROUP_CATEGORIES`): o grupo pesado sem leitor continua com o Wazuh, e
 * a tela não diz "de passagem" de um grupo que ninguém lê assim.
 */
export function isPassthroughSource(source: Pick<AwsSource, 'kind' | 'details'>): boolean {
  return source.kind === 'cloudwatch_log_group' && awsLogGroupReader(source.details) === 'passthrough';
}

/**
 * O teto de leitura do leitor da fonte está cheio na conta? Os mesmos da API (`AWS_MAX_AUTHORIZED_*`): os buckets num
 * teto só, e os grupos de logs um por leitor (o Wazuh do nó e o leitor de passagem). A fonte lida por API não tem teto.
 */
export function awsReadLimitReached(
  source: Pick<AwsSource, 'kind' | 'details'>,
  sources: readonly AwsSource[],
): boolean {
  const { method } = AWS_SOURCE_KIND_INFO[source.kind];
  if (method === 'api') return false;
  const read = sources.filter(isAuthorizedSource);
  if (method === 's3') {
    return (
      read.filter((other) => AWS_SOURCE_KIND_INFO[other.kind].method === 's3').length >=
      AWS_MAX_AUTHORIZED_S3_SOURCES
    );
  }
  const reader = awsLogGroupReader(source.details);
  const max = reader === 'wazuh' ? AWS_MAX_AUTHORIZED_LOG_GROUPS : AWS_MAX_PASSTHROUGH_LOG_GROUPS;
  return (
    read.filter(
      (other) => other.kind === 'cloudwatch_log_group' && awsLogGroupReader(other.details) === reader,
    ).length >= max
  );
}

/**
 * Por que uma fonte que o Verax consegue ler ficou fora da leitura sem ninguém a ter tirado: a regra da leitura por
 * padrão, o teto de leitura da conta ou a região dela fora da leitura (a aba "Regiões").
 */
export type AwsSourceOutReason = AwsSourceDefaultOutReason | 'read_limit' | 'region_excluded';

/**
 * As regiões fora da leitura da conta (`GET …/aws/regions`): vazia enquanto a lista não chegou, ou no nó de antes, sem a
 * aba "Regiões".
 */
export type AwsExcludedRegions = ReadonlySet<string>;
export const NO_EXCLUDED_REGIONS: AwsExcludedRegions = new Set();

/**
 * A fonte está fora da leitura pela região dela? A que saiu junto com a região (revogada com o motivo `region_excluded`)
 * ou a que nunca foi lida, de uma região fora da leitura. A lida (por ex. a trilha de todas as regiões, que fica na de
 * casa) não conta.
 */
export function isInExcludedRegion(source: AwsSource, excluded: AwsExcludedRegions): boolean {
  if (isAwsSourceRegionExcluded(source)) return true;
  return !isAuthorizedSource(source) && excluded.has(source.region);
}

/**
 * O motivo de uma fonte disponível estar fora da leitura: o da regra da leitura por padrão (`awsSourceDefaultOutReason`:
 * ruído, repetição, volume alto, o grupo pesado sem o leitor de passagem, o balanceador) ou, quando a regra a aceita, o
 * teto de leitura da conta cheio (`read_limit`: a descoberta pôs primeiro as de mais valor para a segurança, e esta não
 * coube). Antes de tudo, a região fora da leitura (`region_excluded`), tenha a fonte sido lida antes ou não. null quando não é o caso: já lida, tirada por alguém, sem permissão, fora do ar, ou aceita com lugar no teto
 * (entra na próxima descoberta).
 */
export function awsSourceOutReason(
  source: AwsSource,
  sources: readonly AwsSource[],
  excluded: AwsExcludedRegions = NO_EXCLUDED_REGIONS,
): AwsSourceOutReason | null {
  if (isInExcludedRegion(source, excluded)) return 'region_excluded';
  if (isAuthorizedSource(source) || source.authorization.revokedAt !== null) return null;
  if (source.origin !== 'discovered' || awsSourceGroup(source) !== 'available') return null;
  return awsSourceDefaultOutReason(source) ?? (awsReadLimitReached(source, sources) ? 'read_limit' : null);
}

/**
 * Onde uma fonte sem autorização aparece:
 * - `available`: existe, o Verax lê e pode ser autorizada;
 * - `covered`: existe, mas o mesmo bucket já é lido pelo cadastro manual (autorizar duplicaria a coleta);
 * - `needs_permission`: existe, e falta a permissão (ou ela ainda não foi conferida);
 * - `not_enabled`: o serviço está desligado na conta, ou ligado sem log configurado;
 * - `unsupported`: grava num destino ou num formato que o Verax não lê;
 * - `not_collected`: tipo que o Verax já encontra e ainda não coleta;
 * - `gone`: a autorização foi retirada e a fonte não existe mais na conta.
 */
export const AWS_SOURCE_GROUPS = [
  'available',
  'covered',
  'needs_permission',
  'not_enabled',
  'unsupported',
  'not_collected',
  'gone',
] as const;
export type AwsSourceGroup = (typeof AWS_SOURCE_GROUPS)[number];

/** O grupo de uma fonte sem autorização valendo, pelo que a descoberta e a sondagem disseram dela. */
export function awsSourceGroup(source: AwsSource): AwsSourceGroup {
  if (!source.collectable) return 'not_collected';
  if (source.missingSince !== null) return 'gone';
  if (source.availability === 'not_enabled' || source.availability === 'no_destination') return 'not_enabled';
  if (source.availability !== 'available') return 'unsupported';
  if (source.notes.includes('covered_by_legacy')) return 'covered';
  return source.permission === 'granted' ? 'available' : 'needs_permission';
}

/**
 * A fonte pode entrar num pedido de autorização (a API recusa as outras, e a tela nem as oferece)? O balanceador também
 * precisa da estimativa de volume que vale (`usableEstimate`, em `features/web-attacks`): quem olha isso é a lista. A
 * fonte de uma região fora da leitura só volta com a região.
 */
export function isAuthorizableSource(
  source: AwsSource,
  excluded: AwsExcludedRegions = NO_EXCLUDED_REGIONS,
): boolean {
  return (
    source.origin !== 'legacy' &&
    !isInExcludedRegion(source, excluded) &&
    (!isAuthorizedSource(source) || source.state === 'source_missing') &&
    awsSourceGroup(source) === 'available'
  );
}

/**
 * A ordem dos tipos na tela: a do catálogo, com a API do GuardDuty antes do export dele (a forma recomendada primeiro).
 */
const DISPLAY_ORDER: readonly AwsSourceKind[] = [
  ...AWS_SOURCE_KINDS.filter((kind) => kind !== 'guardduty_export'),
].flatMap((kind) => (kind === 'guardduty' ? (['guardduty', 'guardduty_export'] as const) : [kind]));
const KIND_ORDER = new Map<AwsSourceKind, number>(DISPLAY_ORDER.map((kind, index) => [kind, index]));

/** Por tipo (na ordem da tela), depois o balanceador que aceita conexão da internet, a região e o nome. */
export function compareAwsSources(a: AwsSource, b: AwsSource): number {
  const facing = (source: AwsSource): number => (source.details.internetFacing === true ? 0 : 1);
  return (
    (KIND_ORDER.get(a.kind) ?? 0) - (KIND_ORDER.get(b.kind) ?? 0) ||
    facing(a) - facing(b) ||
    a.region.localeCompare(b.region) ||
    a.name.localeCompare(b.name) ||
    a.id.localeCompare(b.id)
  );
}

export interface AwsSourceGroups {
  /** As fontes com a autorização valendo (as do cadastro manual também): a tabela do acompanhamento. */
  authorized: AwsSource[];
  /** As demais, menos os grupos do CloudWatch Logs, pelo grupo da tela. */
  groups: Readonly<Record<AwsSourceGroup, AwsSource[]>>;
  /** Os grupos do CloudWatch Logs sem autorização: podem ser centenas, e têm a própria lista com busca. */
  logGroups: AwsSource[];
}

/** As fontes da conta separadas como a tela mostra. */
export function groupAwsSources(sources: readonly AwsSource[]): AwsSourceGroups {
  const groups: Record<AwsSourceGroup, AwsSource[]> = {
    available: [],
    covered: [],
    needs_permission: [],
    not_enabled: [],
    unsupported: [],
    not_collected: [],
    gone: [],
  };
  const authorized: AwsSource[] = [];
  const logGroups: AwsSource[] = [];
  for (const source of [...sources].sort(compareAwsSources)) {
    if (isAuthorizedSource(source)) authorized.push(source);
    else if (source.kind === 'cloudwatch_log_group') logGroups.push(source);
    else groups[awsSourceGroup(source)].push(source);
  }
  return { authorized, groups, logGroups };
}

/**
 * O export do GuardDuty traz os mesmos achados da API dele: com os dois na conta, a API é a recomendada e o export fica
 * "coberto pela API". Vale a nota da descoberta e, sem ela, a presença de uma fonte `guardduty` que dá para ler.
 */
export function isCoveredByGuardDutyApi(source: AwsSource, sources: readonly AwsSource[]): boolean {
  if (source.kind !== 'guardduty_export') return false;
  if (source.notes.includes('covered_by_api')) return true;
  return sources.some((other) => other.kind === 'guardduty' && other.availability === 'available');
}

/** A API do GuardDuty é a forma recomendada de ler os achados quando a conta também tem o export. */
export function isRecommendedSource(source: AwsSource, sources: readonly AwsSource[]): boolean {
  if (source.notes.includes('recommended')) return true;
  return (
    source.kind === 'guardduty' &&
    source.availability === 'available' &&
    sources.some((other) => other.kind === 'guardduty_export')
  );
}

/**
 * Antes de ler, o aviso de volume vale para as fontes de volume alto: o log do WAF e os VPC Flow Logs (um evento por
 * requisição ou por conexão), os grupos do CloudWatch Logs e o que a descoberta marcou com a nota `high_volume`. Vale na
 * autorização em lote e no "Ler" de uma fonte só.
 */
export function isHighVolumeSource(source: AwsSource): boolean {
  return (
    source.kind === 'waf' ||
    source.kind === 'vpc_flow_logs' ||
    source.kind === 'cloudwatch_log_group' ||
    source.notes.includes('high_volume')
  );
}

/** A fonte traz achados (lida pela API de um serviço de segurança), e não um fluxo contínuo de eventos? */
export function isFindingSource(source: Pick<AwsSource, 'kind'>): boolean {
  return AWS_SOURCE_KIND_INFO[source.kind].capability === 'findings';
}

/**
 * A fonte é a primeira do tipo dela numa lista já em ordem (`compareAwsSources`)? O que é igual para todas as fontes de
 * um tipo (o que ele traz e como é coletado) é dito uma vez, na primeira, e não repetido em cada linha (E-04).
 */
export function isFirstOfKind(list: readonly AwsSource[], index: number): boolean {
  return index === 0 || list[index - 1]?.kind !== list[index]?.kind;
}

/**
 * O aviso de volume alto já foi dito na fonte anterior do mesmo tipo? Então esta linha não o repete: as fontes do mesmo
 * tipo ficam juntas, e o aviso da primeira vale para as seguintes.
 */
export function repeatsHighVolumeNote(list: readonly AwsSource[], index: number): boolean {
  const source = list[index];
  const previous = list[index - 1];
  return (
    source !== undefined &&
    previous !== undefined &&
    previous.kind === source.kind &&
    previous.notes.includes('high_volume') &&
    source.notes.includes('high_volume')
  );
}

/** O texto de busca de um grupo de logs: o nome e a região, em minúsculas. */
export function matchesLogGroupSearch(source: AwsSource, search: string): boolean {
  const term = search.trim().toLowerCase();
  if (term === '') return true;
  return source.name.toLowerCase().includes(term) || source.region.toLowerCase().includes(term);
}

/**
 * As conferências que impedem dizer "tudo certo": as que falharam; com a coleta andando, as que ainda esperam; e as que
 * passaram com ressalva (a entrada no papel com um aviso, a descoberta que não leu tudo).
 */
export function attentionChecks(onboarding: Pick<AwsOnboarding, 'state' | 'checks'>): AwsOnboardingCheck[] {
  const collecting = onboarding.state === 'collecting' || onboarding.state === 'partial';
  return onboarding.checks.filter(
    (check) =>
      check.status === 'failed' ||
      (collecting && check.status === 'pending') ||
      (check.status === 'ok' && check.code !== null),
  );
}

/** O horário da conferência mais recente da conexão (a entrada no papel, a identidade ou o modelo); null sem nenhuma. */
export function lastVerifiedAt(checks: readonly AwsOnboardingCheck[]): string | null {
  let latest: string | null = null;
  for (const check of checks) {
    if (check.id !== 'assume_role' && check.id !== 'identity' && check.id !== 'template') continue;
    if (check.checkedAt !== null && (latest === null || check.checkedAt > latest)) latest = check.checkedAt;
  }
  return latest;
}
