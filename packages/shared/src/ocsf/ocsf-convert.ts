import type { CloseReason, FindingSeverity, FindingSource, FindingStatus } from '../findings.js';
import { type IncidentStatus, incidentTitleOf, parseCorrelationKeys } from '../incidents.js';
import { MITRE_TACTICS, MITRE_TECHNIQUE_PATTERN } from '../mitre.js';
import {
  OCSF_ACCOUNT_TYPES,
  OCSF_ACTIVITIES,
  OCSF_ANALYTIC_RULE,
  OCSF_CLASSES,
  OCSF_CLOSE_REASON,
  OCSF_FINDING_STATUS,
  OCSF_FINDINGS_CATEGORY,
  OCSF_INCIDENT_STATUS,
  OCSF_INCIDENT_VERDICT,
  OCSF_OBSERVABLE_TYPES,
  OCSF_SEVERITY,
  OCSF_USER_TYPE_OTHER,
  OCSF_VERSION,
  type OcsfActivity,
  type OcsfClassKey,
  type OcsfEnumValue,
  ocsfActivityOf,
  ocsfTypeUid,
} from './ocsf-enums.js';

/**
 * Conversão pura do alerta, da vulnerabilidade e do incidente da Verax para o OCSF (`OCSF_VERSION`), para a exportação
 * (`GET /v1/export/ocsf`). Nada aqui lê banco, rede ou relógio: a mesma entrada dá sempre o mesmo registro.
 *
 * **Só o que o achado já guarda** (regra de produto de 04/12/2026: a Verax nunca guarda nem repassa o log bruto do
 * cliente). A evidência é a mínima que explica o alerta: o evento da API, o usuário, a chave de acesso e o IP de origem
 * que o achado gravou. Nunca `raw_data`, nunca o evento bruto do índice, nunca amostra de requisição.
 *
 * **Perfis.** O perfil `cloud` (o atributo `cloud`, obrigatório com ele) vai quando a origem é uma conta de provedor
 * (AWS, projeto da GCP ou conta do Cloudflare). O alerta do agente numa instância (`agent:<id>`) sai sem perfil: a
 * Verax não sabe em que nuvem a instância está. O incidente também sai sem perfil, porque junta contas: elas vão nos
 * observáveis.
 *
 * **Tempo.** Os horários são em milissegundos desde 1970 (o `timestamp_t` do OCSF). `time` é o do registro, a última
 * mudança do item (`updatedAt`; no item que nunca mudou, é a criação), e não o do evento: o evento vai em
 * `finding_info.first_seen_time`/`last_seen_time` (e `start_time`/`end_time` no incidente), como o OCSF 1.10 pede. A
 * exportação é o retrato do estado atual: o `time` de um mesmo item só avança de uma exportação para a outra, e o SIEM
 * que guarda o último estado por `finding_info.uid` (ou o `unmapped.incident_uid`) fica com o certo, mesmo com o alerta
 * reaberto depois de fechado.
 */

/** O produto que gerou o registro (`metadata.product`). O nome é o `PRODUCT_NAME` do pacote. */
const PRODUCT: OcsfProduct = { name: 'Verax Control', vendor_name: 'Verax' };

/** Os provedores das contas monitoradas, pelo nome que o OCSF usa em `cloud.provider`. */
const CLOUD_PROVIDERS = {
  aws: 'AWS',
  gcp: 'GCP',
  cloudflare: 'Cloudflare',
} as const;
type CloudProvider = keyof typeof CLOUD_PROVIDERS;

/** O provedor de cada fonte de log. O agente nas instâncias do cliente não tem provedor conhecido. */
const PROVIDER_OF_SOURCE: Readonly<Record<FindingSource, CloudProvider | null>> = {
  cloudtrail: 'aws',
  guardduty: 'aws',
  waf: 'aws',
  security_hub: 'aws',
  inspector: 'aws',
  access_analyzer: 'aws',
  vpc_flow: 'aws',
  alb: 'aws',
  cloudwatch_logs: 'aws',
  gcp_audit: 'gcp',
  cloudflare_audit: 'cloudflare',
  cloudflare_waf: 'cloudflare',
  wazuh_agent: null,
};

/** As fontes em que o evento do achado é uma chamada de API (o `eventName` vira `api.operation` na evidência). */
const API_CALL_SOURCES: ReadonlySet<FindingSource> = new Set(['cloudtrail', 'gcp_audit', 'cloudflare_audit']);

/**
 * As fontes em que o evento do achado é o tipo do achado na origem (o tipo do GuardDuty, o do Security Hub, o do Access
 * Analyzer): vai em `finding_info.types`. Nas outras, o campo é texto da Verax ou do motor, e fica de fora.
 */
const FINDING_TYPE_SOURCES: ReadonlySet<FindingSource> = new Set([
  'guardduty',
  'security_hub',
  'access_analyzer',
]);

/** O prefixo da origem dos alertas dos agentes nas instâncias do cliente (`agent:<id>`). */
const AGENT_PREFIX = 'agent:';

/** O tipo do recurso do agente, que não tem nome próprio no OCSF. */
const AGENT_RESOURCE_TYPE = 'Host agent';

/** CVE no evento ou no título (Inspector, a cópia dele no Security Hub e o detector de vulnerabilidades do agente). */
const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/;

/**
 * Identificador de boletim (GHSA, ALAS, RHSA, DSA, USN...): o `vulnerabilityId` do Inspector quando a vulnerabilidade não
 * tem CVE. O nome do detector de código (`python/sql-injection@v1.0`) não é boletim, e não casa.
 */
const ADVISORY_PATTERN = /^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9.:_-]{0,126}$/;

/** O grupo dono do incidente sem responsável: a equipe do cliente no painel (o OCSF pede responsável ou grupo). */
const TENANT_GROUP_TYPE = 'Tenant';

// ---------------------------------------------------------------------------------------------------------------------
// Entrada

/** O alerta (achado) como a exportação lê: só as colunas gravadas, nunca o evento bruto. */
export interface OcsfFindingInput {
  id: string;
  /** A conta de onde veio o evento ou, nos alertas das instâncias, o agente (`agent:<id>`). */
  accountId: string;
  logSource: FindingSource;
  occurredAt: Date;
  /** A versão mais nova do achado na origem; nula quando a origem não tem versão. */
  lastSeenAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  /** A primeira saída de "novo" pela pessoa; nula no alerta que ninguém triou (ou que já nasceu legítimo). */
  triagedAt: Date | null;
  severity: FindingSeverity;
  status: FindingStatus;
  closeReason: CloseReason | null;
  title: string;
  ruleId: string;
  eventName: string | null;
  region: string | null;
  resource: string | null;
  actorUser: string | null;
  actorType: string | null;
  accessKeyId: string | null;
  sourceIp: string | null;
  mitreTactics: readonly string[];
  mitreTechniques: readonly string[];
  incidentId: string | null;
  /** Vulnerabilidade (risco mapeado, `isVulnerabilityFinding` da API), e não alerta de ataque. */
  vulnerability: boolean;
}

/** O alerta dentro do incidente: o que vai em `finding_info_list`. */
export type OcsfIncidentFindingInput = Pick<
  OcsfFindingInput,
  | 'id'
  | 'logSource'
  | 'occurredAt'
  | 'lastSeenAt'
  | 'createdAt'
  | 'updatedAt'
  | 'title'
  | 'ruleId'
  | 'eventName'
  | 'mitreTactics'
  | 'mitreTechniques'
>;

export interface OcsfIncidentInput {
  id: string;
  severity: FindingSeverity;
  status: IncidentStatus;
  riskScore: number;
  findingCount: number;
  firstSeenAt: Date;
  lastSeenAt: Date;
  resolvedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  /** Chaves de agrupamento (`user:`, `key:`, `ip:`, `resource:`). */
  keys: readonly string[];
  /** Contas e agentes dos alertas do incidente. */
  accounts: readonly string[];
  resources: readonly string[];
  mitreTactics: readonly string[];
  mitreTechniques: readonly string[];
  assignee: { id: string; name: string } | null;
  /**
   * Quem confirmou o incidente está registrado (`createdById`). Sem ele (agrupamento automático de antes de 17/11/2026,
   * ou pessoa excluída), o registro sai sem veredito.
   */
  confirmed: boolean;
  /** Os alertas do incidente, do mais antigo ao mais recente (a exportação lê até `OCSF_INCIDENT_MAX_FINDINGS`). */
  findings: readonly OcsfIncidentFindingInput[];
}

/** O que vale para a exportação inteira: o cliente e, se houver, a origem do painel para os links. */
export interface OcsfContext {
  tenantId: string;
  /** A origem do painel do cliente (`https://...`): com ela, cada registro leva o link do item no painel. */
  panelOrigin?: string | undefined;
}

// ---------------------------------------------------------------------------------------------------------------------
// Saída: só os atributos que a exportação emite (o recorte do esquema em `schema/` é o mesmo conjunto).

export interface OcsfProduct {
  name: string;
  vendor_name: string;
}

export interface OcsfMetadata {
  version: string;
  product: OcsfProduct;
  tenant_uid: string;
  profiles?: string[];
}

export interface OcsfAttack {
  tactic?: { uid?: string; name?: string };
  technique?: { uid: string };
  sub_technique?: { uid: string };
}

export interface OcsfFindingInfo {
  uid: string;
  title: string;
  types?: string[];
  data_sources: string[];
  analytic: { type_id: number; type: string; uid: string };
  attacks?: OcsfAttack[];
  created_time: number;
  modified_time: number;
  first_seen_time: number;
  last_seen_time: number;
  src_url?: string;
}

export interface OcsfObservable {
  name: string;
  type_id: number;
  type: string;
  value: string;
}

export interface OcsfCloud {
  provider: string;
  account: { uid: string; type_id: number; type: string };
  region?: string;
  project_uid?: string;
}

export interface OcsfResource {
  uid: string;
  type?: string;
  region?: string;
}

export interface OcsfUser {
  name: string;
  type_id?: number;
  type?: string;
  credential_uid?: string;
}

export interface OcsfEvidence {
  api?: { operation: string };
  actor?: { user: OcsfUser };
  src_endpoint?: { ip: string };
}

interface OcsfBase {
  activity_id: number;
  activity_name: string;
  category_uid: number;
  category_name: string;
  class_uid: number;
  class_name: string;
  type_uid: number;
  type_name: string;
  time: number;
  severity_id: number;
  severity: string;
  status_id: number;
  status: string;
  status_code: string;
  message: string;
  metadata: OcsfMetadata;
  observables?: OcsfObservable[];
  unmapped?: OcsfUnmapped;
}

/**
 * O que não tem atributo na classe (`unmapped`): o ID do incidente, a nota de risco, o total de alertas e, no incidente,
 * as entidades dos observáveis (`entities`), para o nome de cada observável apontar um atributo do próprio registro.
 */
export type OcsfUnmapped = Record<string, string | number | OcsfIncidentEntities>;

/** As entidades do incidente, pelo tipo: os valores que os observáveis dele apontam (`unmapped.entities.ip`...). */
export type OcsfIncidentEntities = Partial<Record<IncidentEntityKind, string[]>>;
type IncidentEntityKind = 'ip' | 'user_name' | 'credential_uid' | 'resource_uid' | 'account_uid';

export interface OcsfDetectionFinding extends OcsfBase {
  class_uid: 2004;
  status_detail?: string;
  is_alert: boolean;
  finding_info: OcsfFindingInfo;
  cloud?: OcsfCloud;
  resources?: OcsfResource[];
  evidences?: OcsfEvidence[];
}

export interface OcsfVulnerability {
  cve?: { uid: string };
  advisory?: { uid: string };
  title: string;
}

export interface OcsfVulnerabilityFinding extends OcsfBase {
  class_uid: 2002;
  status_detail?: string;
  finding_info: OcsfFindingInfo;
  cloud?: OcsfCloud;
  resources?: OcsfResource[];
  vulnerabilities: [OcsfVulnerability];
}

export interface OcsfIncidentFinding extends OcsfBase {
  class_uid: 2005;
  desc: string;
  start_time: number;
  end_time: number;
  resolved_time?: number;
  verdict_id?: number;
  verdict?: string;
  assignee?: { uid: string; name: string };
  assignee_group: { uid: string; type: string };
  finding_info_list: OcsfFindingInfo[];
  attacks?: OcsfAttack[];
  src_url?: string;
}

export type OcsfRecord = OcsfDetectionFinding | OcsfVulnerabilityFinding | OcsfIncidentFinding;

// ---------------------------------------------------------------------------------------------------------------------
// Partes

const ms = (date: Date): number => date.getTime();

function eventHeader<C extends OcsfClassKey>(
  cls: C,
  activity: OcsfActivity,
  severity: FindingSeverity,
  status: OcsfEnumValue,
) {
  const { uid, name } = OCSF_CLASSES[cls];
  const act = OCSF_ACTIVITIES[activity];
  return {
    activity_id: act.id,
    activity_name: act.caption,
    category_uid: OCSF_FINDINGS_CATEGORY.uid,
    category_name: OCSF_FINDINGS_CATEGORY.name,
    class_uid: uid,
    class_name: name,
    type_uid: ocsfTypeUid(uid, act.id),
    type_name: `${name}: ${act.caption}`,
    severity_id: OCSF_SEVERITY[severity].id,
    severity: OCSF_SEVERITY[severity].caption,
    status_id: status.id,
    status: status.caption,
  };
}

function metadataOf(context: OcsfContext, cloud: boolean): OcsfMetadata {
  return {
    version: OCSF_VERSION,
    product: { ...PRODUCT },
    tenant_uid: context.tenantId,
    ...(cloud && { profiles: ['cloud'] }),
  };
}

/**
 * O link do item no painel (a tela Detecções com ele aberto), como nos avisos por e-mail. A origem é só esquema, host e
 * porta (`https://painel.example.com`), sem barra no fim.
 */
function panelLink(context: OcsfContext, param: 'alerta' | 'incidente', id: string): string | undefined {
  if (context.panelOrigin === undefined) return undefined;
  return `${withoutTrailingSlashes(context.panelOrigin)}/?${param}=${encodeURIComponent(id)}`;
}

/** Tira as barras do fim sem expressão regular (a `/\/+$/` é polinomial em texto com muitas barras, segundo o CodeQL). */
function withoutTrailingSlashes(origin: string): string {
  let end = origin.length;
  while (end > 0 && origin[end - 1] === '/') end -= 1;
  return origin.slice(0, end);
}

const unique = (values: readonly string[]): string[] => [...new Set(values.filter((value) => value !== ''))];

/**
 * As táticas e técnicas do MITRE ATT&CK. A Verax grava as duas listas sem dizer qual técnica é de qual tática, então cada
 * uma vai num item próprio (o OCSF pede só um dos três por item): nada de par inventado. A tática conhecida leva o ID
 * (`TA0005`); a de nome novo vai só com o nome. A subtécnica (`T1078.004`) leva a técnica-mãe junto.
 */
export function ocsfAttacks(tactics: readonly string[], techniques: readonly string[]): OcsfAttack[] {
  const attacks: OcsfAttack[] = [];
  for (const name of unique(tactics)) {
    const known = MITRE_TACTICS.find((tactic) => tactic.name === name);
    attacks.push({ tactic: known === undefined ? { name } : { uid: known.id, name } });
  }
  for (const id of unique(techniques)) {
    if (!MITRE_TECHNIQUE_PATTERN.test(id)) continue;
    const [parent] = id.split('.');
    attacks.push(
      id === parent
        ? { technique: { uid: id } }
        : { technique: { uid: parent ?? id }, sub_technique: { uid: id } },
    );
  }
  return attacks;
}

function findingInfoOf(finding: OcsfIncidentFindingInput, context: OcsfContext): OcsfFindingInfo {
  const attacks = ocsfAttacks(finding.mitreTactics, finding.mitreTechniques);
  const lastSeen =
    finding.lastSeenAt !== null && finding.lastSeenAt > finding.occurredAt
      ? finding.lastSeenAt
      : finding.occurredAt;
  const link = panelLink(context, 'alerta', finding.id);
  return {
    uid: finding.id,
    title: finding.title,
    ...(finding.eventName !== null &&
      FINDING_TYPE_SOURCES.has(finding.logSource) && { types: [finding.eventName] }),
    data_sources: [finding.logSource],
    analytic: { type_id: OCSF_ANALYTIC_RULE.id, type: OCSF_ANALYTIC_RULE.caption, uid: finding.ruleId },
    ...(attacks.length > 0 && { attacks }),
    created_time: ms(finding.createdAt),
    modified_time: ms(finding.updatedAt),
    first_seen_time: ms(finding.occurredAt),
    last_seen_time: ms(lastSeen),
    ...(link !== undefined && { src_url: link }),
  };
}

/** O provedor da origem do alerta, ou nulo (agente numa instância, ou fonte sem provedor). */
function providerOf(finding: Pick<OcsfFindingInput, 'accountId' | 'logSource'>): CloudProvider | null {
  if (finding.accountId.startsWith(AGENT_PREFIX)) return null;
  return PROVIDER_OF_SOURCE[finding.logSource];
}

function cloudOf(finding: OcsfFindingInput, provider: CloudProvider): OcsfCloud {
  const accountType = OCSF_ACCOUNT_TYPES[provider];
  return {
    provider: CLOUD_PROVIDERS[provider],
    account: { uid: finding.accountId, type_id: accountType.id, type: accountType.caption },
    ...(finding.region !== null && { region: finding.region }),
    ...(provider === 'gcp' && { project_uid: finding.accountId }),
  };
}

function resourcesOf(finding: OcsfFindingInput, cloud: boolean): OcsfResource[] {
  const resources: OcsfResource[] = [];
  if (finding.resource !== null) {
    resources.push({
      uid: finding.resource,
      // A região só existe no recurso com o perfil `cloud`.
      ...(cloud && finding.region !== null && { region: finding.region }),
    });
  }
  if (finding.accountId.startsWith(AGENT_PREFIX)) {
    resources.push({ uid: finding.accountId, type: AGENT_RESOURCE_TYPE });
  }
  return resources;
}

/** O usuário da origem, quando o achado gravou o nome (o OCSF pede nome, ID ou conta). */
function userOf(finding: OcsfFindingInput): OcsfUser | undefined {
  if (finding.actorUser === null) return undefined;
  return {
    name: finding.actorUser,
    ...(finding.actorType !== null && { type_id: OCSF_USER_TYPE_OTHER, type: finding.actorType }),
    ...(finding.accessKeyId !== null && { credential_uid: finding.accessKeyId }),
  };
}

/** A evidência mínima: só colunas do achado (evento da API, usuário, chave e IP), nunca o evento bruto. */
function evidencesOf(finding: OcsfFindingInput): OcsfEvidence[] {
  const user = userOf(finding);
  const evidence: OcsfEvidence = {
    ...(finding.eventName !== null &&
      API_CALL_SOURCES.has(finding.logSource) && { api: { operation: finding.eventName } }),
    ...(user !== undefined && { actor: { user } }),
    ...(finding.sourceIp !== null && { src_endpoint: { ip: finding.sourceIp } }),
  };
  return Object.keys(evidence).length > 0 ? [evidence] : [];
}

function observable(kind: keyof typeof OCSF_OBSERVABLE_TYPES, name: string, value: string): OcsfObservable {
  const type = OCSF_OBSERVABLE_TYPES[kind];
  return { name, type_id: type.id, type: type.caption, value };
}

/**
 * Os observáveis do alerta: os valores por onde o SIEM cruza registros (pelo `type_id`: um IP é o tipo 2 em todo
 * registro). O nome é o caminho do atributo no próprio registro, como o OCSF pede. O valor que a classe emitida não tem
 * onde pôr (o IP, o usuário e a chave na vulnerabilidade, que não leva `evidences`; a chave sem o nome do usuário, porque
 * o usuário do OCSF pede nome, ID ou conta) vai em `unmapped`, e o observável aponta para lá.
 */
function findingObservables(
  finding: OcsfFindingInput,
  evidences: readonly OcsfEvidence[],
  cloud: boolean,
): { observables: OcsfObservable[]; loose: Record<string, string> } {
  const observables: OcsfObservable[] = [];
  const loose: Record<string, string> = {};
  const add = (
    kind: keyof typeof OCSF_OBSERVABLE_TYPES,
    value: string | null,
    path: string | null,
    key: string,
  ) => {
    if (value === null) return;
    if (path === null) loose[key] = value;
    observables.push(observable(kind, path ?? `unmapped.${key}`, value));
  };
  const evidence = evidences[0];
  const inEvidence = (present: unknown, path: string) => (present === undefined ? null : path);
  add('ip', finding.sourceIp, inEvidence(evidence?.src_endpoint, 'evidences.src_endpoint.ip'), 'src_ip');
  add('userName', finding.actorUser, inEvidence(evidence?.actor, 'evidences.actor.user.name'), 'user_name');
  add(
    'credential',
    finding.accessKeyId,
    inEvidence(evidence?.actor?.user.credential_uid, 'evidences.actor.user.credential_uid'),
    'credential_uid',
  );
  add('resource', finding.resource, 'resources.uid', 'resource_uid');
  if (cloud) add('account', finding.accountId, 'cloud.account.uid', 'account_uid');
  return { observables, loose };
}

/**
 * O status, a atividade e o desfecho do alerta, pela tabela única. A hora do registro é a da última mudança: o alerta
 * reaberto (de volta a "novo") sai como Update, com hora depois do Close que o SIEM já recebeu.
 */
function findingState(
  finding: Pick<OcsfFindingInput, 'status' | 'closeReason' | 'createdAt' | 'updatedAt' | 'triagedAt'>,
) {
  const { status, activity } = OCSF_FINDING_STATUS[finding.status];
  const reason = finding.closeReason;
  return {
    status,
    activity: ocsfActivityOf(activity, finding),
    time: ms(finding.updatedAt),
    statusCode: reason === null ? finding.status : `${finding.status}/${reason}`,
    statusDetail: reason === null ? undefined : OCSF_CLOSE_REASON[reason].detail,
  };
}

/** A vulnerabilidade com identificador (CVE ou boletim); sem ele, o achado sai como Detection Finding. */
function vulnerabilityOf(finding: OcsfFindingInput): OcsfVulnerability | null {
  const cve = CVE_PATTERN.exec(finding.eventName ?? '') ?? CVE_PATTERN.exec(finding.title);
  if (cve !== null) return { cve: { uid: cve[0] }, title: finding.title };
  if (finding.eventName !== null && ADVISORY_PATTERN.test(finding.eventName)) {
    return { advisory: { uid: finding.eventName }, title: finding.title };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Conversões

/**
 * O alerta no OCSF: Detection Finding (2004) ou, na vulnerabilidade com CVE ou boletim, Vulnerability Finding (2002).
 * A vulnerabilidade sem identificador (o detector de código do Inspector) sai como Detection Finding, porque o
 * Vulnerability Finding exige exatamente um de CVE, CWE ou boletim.
 */
export function findingToOcsf(
  finding: OcsfFindingInput,
  context: OcsfContext,
): OcsfDetectionFinding | OcsfVulnerabilityFinding {
  const provider = providerOf(finding);
  const cloud = provider === null ? undefined : cloudOf(finding, provider);
  const state = findingState(finding);
  const resources = resourcesOf(finding, cloud !== undefined);
  const vulnerability = finding.vulnerability ? vulnerabilityOf(finding) : null;
  // A evidência só existe no Detection Finding (o Vulnerability Finding não tem o atributo).
  const evidences = vulnerability === null ? evidencesOf(finding) : [];
  const found = findingObservables(finding, evidences, cloud !== undefined);
  const unmapped = {
    ...found.loose,
    ...(finding.incidentId !== null && { incident_uid: finding.incidentId }),
  };
  const observables = [
    ...found.observables,
    ...(vulnerability?.cve === undefined
      ? []
      : [observable('cve', 'vulnerabilities.cve.uid', vulnerability.cve.uid)]),
    ...(vulnerability?.advisory === undefined
      ? []
      : [observable('advisory', 'vulnerabilities.advisory.uid', vulnerability.advisory.uid)]),
  ];
  const common = {
    time: state.time,
    status_code: state.statusCode,
    ...(state.statusDetail !== undefined && { status_detail: state.statusDetail }),
    message: finding.title,
    metadata: metadataOf(context, cloud !== undefined),
    finding_info: findingInfoOf(finding, context),
    ...(cloud !== undefined && { cloud }),
    ...(resources.length > 0 && { resources }),
    ...(observables.length > 0 && { observables }),
    ...(Object.keys(unmapped).length > 0 && { unmapped }),
  };
  if (vulnerability !== null) {
    return {
      ...eventHeader('vulnerability', state.activity, finding.severity, state.status),
      class_uid: OCSF_CLASSES.vulnerability.uid,
      ...common,
      vulnerabilities: [vulnerability],
    };
  }
  return {
    ...eventHeader('detection', state.activity, finding.severity, state.status),
    class_uid: OCSF_CLASSES.detection.uid,
    ...common,
    // Alerta em aberto é sinal para o SIEM; o fechado, não (o OCSF sugere falso ou ausente no Close). A vulnerabilidade
    // sem CVE nem boletim também não: é risco mapeado, não alerta (`isVulnerabilityFinding`), como no registro 2002.
    is_alert: !finding.vulnerability && state.activity !== 'close',
    ...(evidences.length > 0 && { evidences }),
  };
}

/** O tipo do observável de cada entidade do incidente. */
const ENTITY_OBSERVABLE: Readonly<Record<IncidentEntityKind, keyof typeof OCSF_OBSERVABLE_TYPES>> = {
  ip: 'ip',
  user_name: 'userName',
  credential_uid: 'credential',
  resource_uid: 'resource',
  account_uid: 'account',
};

/**
 * As entidades do incidente: as chaves do agrupamento, os recursos e as contas (sem os agentes). A classe 2005 não tem
 * atributo para elas (nem `evidences`, `resources` ou `cloud`): vão em `unmapped.entities`, e os observáveis apontam
 * para lá, porque o nome do observável é o caminho de um atributo do próprio registro.
 */
function incidentEntities(incident: OcsfIncidentInput): OcsfIncidentEntities {
  const keys = parseCorrelationKeys(incident.keys);
  const all: Record<IncidentEntityKind, string[]> = {
    ip: unique(keys.ip ?? []),
    user_name: unique(keys.user ?? []),
    credential_uid: unique(keys.key ?? []),
    resource_uid: unique([...(keys.resource ?? []), ...incident.resources]),
    account_uid: unique(incident.accounts).filter((account) => !account.startsWith(AGENT_PREFIX)),
  };
  return Object.fromEntries(Object.entries(all).filter(([, values]) => values.length > 0));
}

function incidentObservables(entities: OcsfIncidentEntities): OcsfObservable[] {
  return (Object.keys(ENTITY_OBSERVABLE) as IncidentEntityKind[]).flatMap((kind) =>
    (entities[kind] ?? []).map((value) =>
      observable(ENTITY_OBSERVABLE[kind], `unmapped.entities.${kind}`, value),
    ),
  );
}

/**
 * O incidente no OCSF: Incident Finding (2005). Os alertas dele vão em `finding_info_list` (até o teto da exportação;
 * o total fica em `unmapped.finding_count`). O incidente confirmado por uma pessoa leva o veredito `True Positive`; o
 * sem quem confirmou registrado sai sem veredito. Sem responsável, o grupo dono é a equipe do cliente (o OCSF pede
 * responsável ou grupo). Reaberto, sai como Update, com a hora da reabertura.
 *
 * A classe não tem atributo para o ID do incidente: ele vai em `unmapped.incident_uid`, o mesmo nome com que o registro
 * de cada alerta aponta o incidente dele, para o SIEM cruzar os dois (e reconhecer o mesmo incidente numa exportação
 * seguinte).
 */
export function incidentToOcsf(incident: OcsfIncidentInput, context: OcsfContext): OcsfIncidentFinding {
  const { status, activity } = OCSF_INCIDENT_STATUS[incident.status];
  const title = incidentTitleOf(incident.keys);
  const attacks = ocsfAttacks(incident.mitreTactics, incident.mitreTechniques);
  const entities = incidentEntities(incident);
  const observables = incidentObservables(entities);
  const link = panelLink(context, 'incidente', incident.id);
  return {
    ...eventHeader('incident', ocsfActivityOf(activity, incident), incident.severity, status),
    class_uid: OCSF_CLASSES.incident.uid,
    time: ms(incident.updatedAt),
    status_code: incident.status,
    message: title,
    desc: title,
    start_time: ms(incident.firstSeenAt),
    end_time: ms(incident.lastSeenAt),
    ...(incident.status === 'resolved' &&
      incident.resolvedAt !== null && { resolved_time: ms(incident.resolvedAt) }),
    ...(incident.confirmed && {
      verdict_id: OCSF_INCIDENT_VERDICT.id,
      verdict: OCSF_INCIDENT_VERDICT.caption,
    }),
    ...(incident.assignee !== null && {
      assignee: { uid: incident.assignee.id, name: incident.assignee.name },
    }),
    assignee_group: { uid: context.tenantId, type: TENANT_GROUP_TYPE },
    finding_info_list: incident.findings.map((finding) => findingInfoOf(finding, context)),
    ...(attacks.length > 0 && { attacks }),
    ...(link !== undefined && { src_url: link }),
    metadata: metadataOf(context, false),
    ...(observables.length > 0 && { observables }),
    unmapped: {
      incident_uid: incident.id,
      risk_score: incident.riskScore,
      finding_count: incident.findingCount,
      ...(Object.keys(entities).length > 0 && { entities }),
    },
  };
}
