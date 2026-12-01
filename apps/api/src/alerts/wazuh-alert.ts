import { isIP } from 'node:net';
import { extractFindingChange, type FindingChange } from '@verax/shared';
import { z } from 'zod';

/**
 * Alerta do Wazuh como a API o lê do indexer (T5.2 e T5.3).
 *
 * O envelope (id, horário e regra) é validado por schema. Do evento da AWS, em `data.aws`, só saem os campos que a
 * API usa, cada um conferido no formato; o resto do documento não é guardado (o detalhe do achado relê o evento no
 * indexer, saneado). Formatos conferidos no código do módulo aws-s3 do Wazuh 4.14.9:
 * - o evento original da AWS fica em `data.aws`, com `source` e `log_info.s3bucket` (o bucket que o módulo leu);
 * - o CloudTrail e os flow logs da VPC ganham `aws_account_id`, a conta da pasta `AWSLogs/<conta>` lida. No GuardDuty
 *   e no WAF, a conta vem do próprio evento, que o cliente controla (por isso a T5.2 cruza com o bucket de origem);
 * - nos flow logs (`source: vpc`), cada registro vira um evento com os 14 campos do formato padrão, e o módulo troca o
 *   início e o fim (`start`, `end`) pelo horário em ISO 8601. O `account_id` do registro é o dono da interface, que
 *   numa VPC compartilhada é outra conta e, numa interface criada por um serviço da AWS, vem como `unknown`: não
 *   decide de quem é o alerta;
 * - listas de um elemento viram o próprio elemento (os acessos aceitam os dois);
 * - o decoder JSON do analysisd grava cada campo de `data.aws` como texto (conferido no wazuh-logtest do 4.14.9): o
 *   inteiro que cabe em 32 bits sai como o próprio número (`"22"`, `"8"`), os outros números com seis casas
 *   (`"5.500000"` e o horário do WAF, em milissegundos, `"1793527200000.000000"`), e os booleanos como `"true"` e
 *   `"false"`. Os números lidos aqui aceitam esse texto e o número em si, e os dois dão o mesmo valor.
 */

/**
 * As fontes que o módulo aws-s3 coleta de buckets (infra/wazuh/scripts/render-manager-config.py), pelo `aws.source` de
 * cada evento: `vpc` é o dos flow logs (o tipo `vpcflow` do módulo).
 */
export const AWS_SOURCES = ['cloudtrail', 'guardduty', 'waf', 'vpc'] as const;
export type AwsSource = (typeof AWS_SOURCES)[number];

/**
 * As correlações dos flow logs da VPC (`infra/wazuh/config/manager/rules/verax_aws_flow_rules.xml`): a varredura
 * vinda do mesmo endereço (100400) e a insistência em porta de administração remota (100401). Um registro sozinho
 * nunca vira alerta (as regras do Wazuh para ele ficam abaixo do corte do nó); o alerta é da contagem, e o evento que
 * vem nele é só o registro que a fechou. Por isso a identidade do achado não é a do registro: é o endereço de origem
 * (`flowCorrelationSchema`).
 */
export const VPC_FLOW_CORRELATION_RULES: readonly string[] = ['100400', '100401'];

/**
 * A injeção (SQL ou XSS) barrada pelo WAF (`infra/wazuh/config/manager/rules/verax_aws_waf_rules.xml`): o bloqueio por
 * uma regra de injeção de grupo da AWS (100510) ou do próprio cliente (100511), e a rajada deles (100512). Um ataque é
 * uma rajada de requisições: com a identidade da requisição, cada uma viraria um achado. A identidade é a da Web ACL e do
 * IP, com a versão na hora cheia (`wafInjectionSchema`), como nas correlações dos flow logs.
 */
export const WAF_INJECTION_RULES: readonly string[] = ['100510', '100511', '100512'];

export interface WazuhAwsAlert {
  /** ID do alerta no Wazuh. Muda a cada leitura do mesmo evento; o detalhe do achado busca o evento bruto por ele. */
  id: string;
  /**
   * Identidade do evento na própria AWS, montada só com campos do log original (`NATIVE_ID`):
   * - CloudTrail: `eventID`;
   * - GuardDuty: `id` do achado e, na sondagem de porta, `/<IP>:<porta>` de quem sondou;
   * - WAF: `<timestamp>/<clientIp>/<requestId>`;
   * - flow logs da VPC: a interface, o início da janela, a origem, o destino, o protocolo e a ação do registro; nas
   *   correlações (`VPC_FLOW_CORRELATION_RULES`), só o endereço de origem.
   * Repete-se quando o mesmo evento volta ao indexer (snapshot restaurado, `--reparse`, achado do GuardDuty
   * atualizado), por isso é a base da chave do achado. Ausente ou fora do formato, a chave usa o `id` do alerta.
   */
  nativeId?: string;
  /** ISO 8601 em UTC. */
  timestamp: string;
  rule: {
    id: string;
    level: number;
    description: string;
    groups: string[];
    mitre: { ids: string[]; tactics: string[]; techniques: string[] };
  };
  source: AwsSource;
  /** Bucket de onde o módulo leu o evento. */
  bucket: string;
  /** Contas citadas no evento (sem repetição). `null` quando algum campo de conta está fora do formato. */
  accounts: string[] | null;
  region?: string;
  /** Nome do evento: `eventName` do CloudTrail, `type` do GuardDuty, ação e regra do WAF, ação do flow log. */
  eventName?: string;
  /** Severidade dada pela própria AWS (GuardDuty, de 0 a 10). */
  awsSeverity?: number;
  /**
   * Só no GuardDuty: a versão do achado, pelo `updatedAt` que a AWS grava em toda versão e que só avança (ISO 8601
   * em UTC). O GuardDuty soma a atividade nova ao mesmo achado (mesmo `id`, `service.count` maior) e grava outra
   * versão; é este horário que diz se a versão relida é a mesma ou uma nova. O `service.eventLastSeen` não entra:
   * ora um, ora outro, as versões seriam comparadas por horários de natureza diferente, e uma versão nova cujo
   * `eventLastSeen` ficasse atrás do `updatedAt` da anterior cairia como antiga.
   *
   * Nas correlações dos flow logs da VPC, a versão é a hora cheia (UTC) do registro que fechou a contagem: a rajada
   * do mesmo endereço em outra hora é a atividade nova do mesmo achado, e segue a mesma regra de reincidência.
   */
  lastSeenAt?: string;
  /**
   * Só no GuardDuty, com id nativo: o `id` do achado sozinho. Na sondagem de porta, o `nativeId` leva o IP e a porta
   * do item, e este campo fica só com o achado inteiro: a reincidência é dele, uma por versão, por mais itens que o
   * wodle separe. Nas correlações dos flow logs da VPC, o endereço de origem (igual ao `nativeId`).
   */
  findingId?: string;
  actor: {
    /** ARN ou nome da identidade que agiu. */
    user?: string;
    /** Tipo da identidade (Root, IAMUser, AssumedRole...). */
    identityType?: string;
    accessKeyId?: string;
    ip?: string;
  };
  /** Recurso afetado, como `tipo:identificador` (ex.: `s3:meu-bucket`, `ec2:i-0abc`, `eni:eni-0abc`). */
  resource?: string;
  /**
   * Só no CloudTrail: a alteração registrada no evento, reduzida e saneada (`extractFindingChange` de `@verax/shared`: só
   * campos de uma lista fechada, sem documento de política, senha, token nem texto livre). Ausente quando o serviço ou a
   * chamada não estão na lista.
   */
  change?: FindingChange;
}

export type ParsedAlert =
  { ok: true; alert: WazuhAwsAlert } | { ok: false; reason: 'invalid_alert' | 'not_aws'; id: string | null };

const isoTimestamp = z.iso.datetime({ offset: true });
export const ALERT_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const ACCOUNT_ID = /^\d{12}$/;
const ACCESS_KEY_ID = /^(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,124}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const REGION = /^[a-z]{2}(-gov)?-[a-z]+-\d$/;

/** O Wazuh grava o fuso sem dois-pontos (`+0000`), que o validador ISO recusa; o resto da API usa UTC. */
export function normalizeTimestamp(value: string): string | null {
  const withColon = /[+-]\d{4}$/.test(value) ? `${value.slice(0, -2)}:${value.slice(-2)}` : value;
  if (!isoTimestamp.safeParse(withColon).success) return null;
  return new Date(withColon).toISOString();
}

const shortList = (max: number) => z.array(z.string().max(max)).max(64).default([]);

/** A regra que casou, como o Wazuh grava em todo alerta (o mesmo formato nos alertas dos agentes). */
export const alertRuleSchema = z.object({
  id: z.string().regex(/^\d{1,9}$/),
  level: z.number().int().min(0).max(16),
  description: z.string().min(1).max(2048),
  groups: shortList(128),
  mitre: z.object({ id: shortList(32), tactic: shortList(128), technique: shortList(256) }).optional(),
});

const envelopeSchema = z.object({
  id: z.string().regex(ALERT_ID),
  timestamp: z.string().max(64),
  rule: alertRuleSchema,
  data: z
    .object({
      integration: z.string().max(64).optional(),
      aws: z.record(z.string(), z.unknown()).optional(),
    })
    .optional(),
});

/**
 * Lê um caminho no evento. Numa lista, segue o primeiro item (o wodle transforma listas de um item em objeto). Só
 * lê: cada passo pega a propriedade própria pelo descritor, sem passar pelo protótipo nem chamar getter.
 */
export function at(value: unknown, ...path: string[]): unknown {
  let current = value;
  for (const key of path) {
    if (Array.isArray(current)) current = current[0];
    if (current === null || typeof current !== 'object') return undefined;
    current = Object.getOwnPropertyDescriptor(current, key)?.value;
  }
  return current;
}

/** Caractere de controle (categoria Cc do Unicode: U+0000 a U+001F e U+007F a U+009F). */
function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

/** Texto curto e sem caractere de controle; qualquer outra coisa vira ausente. */
export function text(value: unknown, max = 256): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= max && !hasControlCharacter(value)
    ? value
    : undefined;
}

/**
 * Texto curto que bate com um dos padrões deste arquivo (ou do `agent-alert.ts`). Os padrões são lineares (ancorados,
 * com classes de caracteres e quantificadores limitados, sem aninhamento), e o texto já chega com no máximo `max`
 * caracteres.
 */
export function matching(value: unknown, pattern: RegExp, max = 256): string | undefined {
  // nosemgrep: ajinabraham.njsscan.dos.regex_dos.regex_dos
  const found = text(value, max);
  return found !== undefined && pattern.test(found) ? found : undefined;
}

export function ip(value: unknown): string | undefined {
  const found = text(value, 64);
  return found !== undefined && isIP(found) !== 0 ? found : undefined;
}

export function firstOf<T>(...values: (T | undefined)[]): T | undefined {
  return values.find((value) => value !== undefined);
}

/** Inteiro sem sinal: o número ou o texto que o Wazuh grava (`"22"`, `"1793527200000.000000"`). */
const unsignedSchema = (max: number) =>
  z
    .union([
      z.number(),
      z
        .string()
        .regex(/^\d{1,16}$|^\d{1,16}\.0{1,6}$/)
        .transform(Number),
    ])
    .pipe(z.number().int().min(0).max(max));

/** Severidade do GuardDuty, de 0 a 10: o número ou o texto que o Wazuh grava (`"8"`, `"5.500000"`). */
const awsSeveritySchema = z
  .union([
    z.number(),
    z
      .string()
      .regex(/^\d{1,2}$|^\d{1,2}\.\d{1,6}$/)
      .transform(Number),
  ])
  .pipe(z.number().min(0).max(10));

/** Horário gravado pela AWS no evento (ISO 8601 com fuso, inclusive na forma sem dois-pontos), em UTC. */
const eventTimeSchema = z
  .string()
  .max(64)
  .transform((value, context) => {
    const normalized = normalizeTimestamp(value);
    if (normalized !== null) return normalized;
    context.issues.push({ code: 'custom', message: 'horário fora do formato', input: value });
    return z.NEVER;
  });

function eventTime(value: unknown): string | undefined {
  const parsed = eventTimeSchema.safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

interface Arn {
  service: string;
  region: string;
  account: string;
  resource: string;
}

const PARTITIONS = new Set(['aws', 'aws-cn', 'aws-us-gov', 'aws-eusc']);

/** `arn:<partição>:<serviço>:<região>:<conta>:<recurso>`; o recurso pode ter dois-pontos. */
function parseArn(value: string): Arn | null {
  const parts = value.split(':');
  if (parts.length < 6 || parts[0] !== 'arn' || !PARTITIONS.has(parts[1] ?? '')) return null;
  const [, , service = '', region = '', account = '', ...resource] = parts;
  return { service, region, account, resource: resource.join(':') };
}

/**
 * Contas citadas no evento, pelos campos de cada fonte. Um campo presente fora do formato invalida a lista (`null`):
 * o alerta vai para a fila sem dono em vez de ser atribuído por um campo que sobrou.
 */
export function accountsOf(source: AwsSource, aws: Record<string, unknown>): string[] | null {
  const plain: unknown[] = [];
  const arns: { value: unknown; service: string }[] = [];
  if (source === 'cloudtrail') {
    plain.push(aws['aws_account_id'], aws['recipientAccountId']);
  } else if (source === 'vpc') {
    // Só a conta da pasta lida. O `account_id` do registro (o dono da interface) não entra: ver o cabeçalho.
    plain.push(aws['aws_account_id']);
  } else if (source === 'guardduty') {
    plain.push(aws['accountId']);
    arns.push({ value: aws['arn'], service: 'guardduty' });
  } else {
    arns.push({ value: aws['webaclId'], service: 'wafv2' });
  }

  const accounts = new Set<string>();
  for (const value of plain) {
    if (value === undefined) continue;
    if (typeof value !== 'string' || !ACCOUNT_ID.test(value)) return null;
    accounts.add(value);
  }
  for (const { value, service } of arns) {
    if (value === undefined) continue;
    const arn = typeof value === 'string' && value.length <= 2048 ? parseArn(value) : null;
    if (arn === null || arn.service !== service || !ACCOUNT_ID.test(arn.account)) return null;
    accounts.add(arn.account);
  }
  return [...accounts].sort();
}

function cloudTrailDetails(aws: Record<string, unknown>): Partial<WazuhAwsAlert> {
  const identity = aws['userIdentity'];
  const params = aws['requestParameters'];
  const bucket = matching(at(params, 'bucketName'), BUCKET);
  const instance = matching(at(params, 'instanceId'), /^i-[0-9a-f]{8,32}$/);
  const group = matching(at(params, 'groupId'), /^sg-[0-9a-f]{8,32}$/);
  const userName = text(at(params, 'userName'), 128);
  const roleName = text(at(params, 'roleName'), 128);
  return {
    region: matching(aws['awsRegion'], REGION),
    eventName: text(aws['eventName'], 128),
    actor: {
      user: firstOf(
        text(at(identity, 'arn'), 2048),
        text(at(identity, 'sessionContext', 'sessionIssuer', 'arn'), 2048),
        text(at(identity, 'userName'), 128),
      ),
      identityType: text(at(identity, 'type'), 64),
      accessKeyId: matching(at(identity, 'accessKeyId'), ACCESS_KEY_ID, 128),
      // Chamadas feitas por serviços da AWS trazem o nome do serviço, não um IP.
      ip: ip(aws['sourceIPAddress']),
    },
    change: extractFindingChange(aws) ?? undefined,
    resource: firstOf(
      bucket && `s3:${bucket}`,
      instance && `ec2:${instance}`,
      group && `sg:${group}`,
      userName && `iam-user:${userName}`,
      roleName && `iam-role:${roleName}`,
    ),
  };
}

function guardDutyDetails(aws: Record<string, unknown>): Partial<WazuhAwsAlert> {
  const resource = aws['resource'];
  const action = at(aws, 'service', 'action');
  const severity = awsSeveritySchema.safeParse(aws['severity']);
  const instance = matching(at(resource, 'instanceDetails', 'instanceId'), /^i-[0-9a-f]{8,32}$/);
  const bucket = matching(at(resource, 's3BucketDetails', 'name'), BUCKET);
  return {
    region: matching(aws['region'], REGION),
    eventName: text(aws['type'], 256),
    awsSeverity: severity.success ? severity.data : undefined,
    // A versão é o `updatedAt` do achado, presente em toda versão. Sem reserva no `service.eventLastSeen`: as versões
    // de um achado são sempre comparadas pelo mesmo horário.
    lastSeenAt: eventTime(aws['updatedAt']),
    actor: {
      user: firstOf(
        text(at(resource, 'accessKeyDetails', 'userName'), 128),
        text(at(resource, 'accessKeyDetails', 'principalId'), 256),
      ),
      identityType: text(at(resource, 'accessKeyDetails', 'userType'), 64),
      accessKeyId: matching(at(resource, 'accessKeyDetails', 'accessKeyId'), ACCESS_KEY_ID, 128),
      ip: firstOf(
        ip(at(action, 'awsApiCallAction', 'remoteIpDetails', 'ipAddressV4')),
        ip(at(action, 'networkConnectionAction', 'remoteIpDetails', 'ipAddressV4')),
        ip(at(action, 'portProbeAction', 'portProbeDetails', 'remoteIpDetails', 'ipAddressV4')),
      ),
    },
    resource: firstOf(instance && `ec2:${instance}`, bucket && `s3:${bucket}`),
  };
}

function wafDetails(aws: Record<string, unknown>): Partial<WazuhAwsAlert> {
  const webAcl = text(aws['webaclId'], 2048);
  const arn = webAcl === undefined ? null : parseArn(webAcl);
  const action = text(aws['action'], 32);
  const rule = text(aws['terminatingRuleId'], 256);
  return {
    region: arn !== null && REGION.test(arn.region) ? arn.region : undefined,
    eventName: action && (rule ? `${action}:${rule}` : action),
    actor: { ip: ip(at(aws, 'httpRequest', 'clientIp')) },
    resource: webAcl && `waf:${webAcl}`,
  };
}

const INTERFACE_ID = /^eni-[0-9a-f]{8,32}$/;
/** A região de um flow log, pela pasta do objeto lido (`…/vpcflowlogs/<região>/…`): o registro não a traz. */
const FLOW_LOG_REGION = /\/vpcflowlogs\/([a-z0-9-]{1,32})\//;

function vpcFlowDetails(aws: Record<string, unknown>): Partial<WazuhAwsAlert> {
  const file = text(at(aws, 'log_info', 'log_file'), 1024);
  const region = file === undefined ? undefined : FLOW_LOG_REGION.exec(file)?.[1];
  const networkInterface = matching(aws['interface_id'], INTERFACE_ID, 64);
  return {
    region: matching(region, REGION),
    eventName: matching(aws['action'], /^[A-Z]{1,16}$/, 16),
    // Quem abriu a conexão; o destino é a interface da conta.
    actor: { ip: ip(aws['srcaddr']) },
    resource: networkInterface && `eni:${networkInterface}`,
  };
}

const DETAILS: Record<AwsSource, (aws: Record<string, unknown>) => Partial<WazuhAwsAlert>> = {
  cloudtrail: cloudTrailDetails,
  guardduty: guardDutyDetails,
  waf: wafDetails,
  vpc: vpcFlowDetails,
};

/**
 * ID do evento na AWS, como cada fonte grava: UUID no CloudTrail, 32 caracteres hexadecimais no GuardDuty e, no WAF,
 * o ID da requisição de quem fica na frente dele (ALB, CloudFront em base64, API Gateway). Uma classe de caracteres só,
 * sem espaço nem caractere de controle, com tamanho limitado.
 */
const nativeIdSchema = z.string().regex(/^[A-Za-z0-9._:+/=-]{1,128}$/);

/** IP (v4 ou v6) só com dígitos, letras hexadecimais, pontos e dois-pontos: sem zona (`%`) nem espaço. */
const ipSchema = z
  .string()
  .regex(/^[0-9A-Fa-f.:]{2,45}$/)
  .refine((value) => isIP(value) !== 0);

/**
 * Quem sondou, no achado de sondagem de porta do GuardDuty. O módulo aws-s3 do Wazuh
 * (`AWSGuardDutyBucket.reformat_msg`) divide o achado com mais de um item em `portProbeDetails` em um evento por
 * item, todos com o mesmo `id`, e cada evento traz um item só, como objeto. Sem o IP e a porta na chave, só o
 * primeiro item viraria achado, e os outros IPs cairiam como duplicados.
 */
const portProbeDetailSchema = z
  .object({
    remoteIpDetails: z.object({ ipAddressV4: ipSchema }),
    localPortDetails: z.object({ port: unsignedSchema(65_535) }),
  })
  .transform((detail) => `${detail.remoteIpDetails.ipAddressV4}:${detail.localPortDetails.port}`);

/**
 * O id nativo e, só no GuardDuty, o `id` do achado inteiro (igual ao nativo fora da sondagem de porta). Nas correlações
 * dos flow logs, também a versão do achado (`lastSeenAt`), que nas outras fontes sai dos detalhes do evento.
 */
interface NativeIdentity {
  nativeId: string;
  findingId?: string;
  lastSeenAt?: string;
}

/**
 * Identidade de cada evento, só com campos do log original (os mesmos a cada releitura):
 * - CloudTrail: `eventID`, gerado pela AWS.
 * - GuardDuty: `id` do achado. Na sondagem de porta, mais `/<IP>:<porta>` do item; item fora do formato (sem IPv4,
 *   por exemplo) deixa o alerta sem id nativo, e a chave fica no `id` do alerta: nunca junta dois IPs. O `id` sozinho
 *   sai em `findingId`, para a reincidência, que é do achado inteiro.
 * - WAF: `<timestamp>/<clientIp>/<requestId>`. Atrás de um ALB, o `requestId` é o trace ID, que o cliente HTTP
 *   escolhe (`X-Amzn-Trace-Id: Root=...`) e que se repete em todas as chamadas de um mesmo trace do X-Ray. Sozinho,
 *   ele deixaria quem ataca repetir o mesmo valor e fazer cada rajada nova cair como duplicada da primeira. O horário
 *   (em milissegundos) é o do WAF, e o IP é o da conexão que a AWS recebeu: nenhum dos dois vem de cabeçalho. Com 13
 *   dígitos, o horário passa de 32 bits e chega do Wazuh com seis casas (`"1793527200000.000000"`); no id, vai o
 *   inteiro.
 * - Flow logs da VPC: o registro não tem id. A AWS junta numa linha só os pacotes de um mesmo fluxo (origem, destino,
 *   portas e protocolo) numa interface, numa janela e com uma ação: esses campos identificam o registro
 *   (`<interface>/<início>/<origem>-<porta>/<destino>-<porta>/<protocolo>/<ação>`). O registro sem tráfego (`NODATA`,
 *   com traços no lugar dos endereços) fica sem id nativo.
 */
const NATIVE_ID: Record<AwsSource, z.ZodType<NativeIdentity>> = {
  cloudtrail: z.object({ eventID: nativeIdSchema }).transform((event) => ({ nativeId: event.eventID })),
  guardduty: z.object({ id: nativeIdSchema, service: z.unknown() }).transform((finding, context) => {
    const probe = at(finding.service, 'action', 'portProbeAction', 'portProbeDetails');
    if (probe === undefined) return { nativeId: finding.id, findingId: finding.id };
    const detail = portProbeDetailSchema.safeParse(probe);
    if (detail.success) return { nativeId: `${finding.id}/${detail.data}`, findingId: finding.id };
    context.issues.push({ code: 'custom', message: 'portProbeDetails fora do formato', input: probe });
    return z.NEVER;
  }),
  waf: z
    .object({
      timestamp: unsignedSchema(Number.MAX_SAFE_INTEGER),
      httpRequest: z.object({ clientIp: ipSchema, requestId: nativeIdSchema }),
    })
    .transform(({ timestamp, httpRequest }) => ({
      nativeId: `${timestamp}/${httpRequest.clientIp}/${httpRequest.requestId}`,
    })),
  vpc: z
    .object({
      interface_id: z.string().regex(INTERFACE_ID),
      // O início da janela, como o módulo o grava (ISO 8601 em UTC, ao segundo).
      start: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/),
      srcaddr: ipSchema,
      dstaddr: ipSchema,
      srcport: unsignedSchema(65_535),
      dstport: unsignedSchema(65_535),
      protocol: unsignedSchema(255),
      action: z.string().regex(/^[A-Z]{1,16}$/),
    })
    .transform((flow) => ({
      nativeId: [
        flow.interface_id,
        flow.start,
        `${flow.srcaddr}-${flow.srcport}`,
        `${flow.dstaddr}-${flow.dstport}`,
        flow.protocol,
        flow.action,
      ].join('/'),
    })),
};

function nativeIdOf(source: AwsSource, aws: Record<string, unknown>): NativeIdentity | undefined {
  const parsed = NATIVE_ID[source].safeParse(aws);
  return parsed.success ? parsed.data : undefined;
}

/** O começo da hora (UTC) de um horário ISO 8601 já normalizado (`2026-11-01T10:07:31.000Z`). */
const hourOf = (iso: string): string => `${iso.slice(0, 13)}:00:00.000Z`;

/**
 * A identidade de um alerta de correlação dos flow logs da VPC (`VPC_FLOW_CORRELATION_RULES`), só com campos do
 * registro que fechou a contagem:
 * - o achado é a regra, a conta e o **endereço de origem** (a regra e a conta entram na chave, em `wazuhFindingKey`):
 *   toda rajada do mesmo endereço na mesma conta é o mesmo achado, seja qual for o registro que a fechou. Com a
 *   identidade do registro, cada alerta viraria um achado, e a mesma rajada relida (o `--reparse`, um snapshot
 *   restaurado) fecharia noutro registro e duplicaria;
 * - a versão é a **hora cheia** (UTC) do início da janela desse registro. Reler a mesma rajada cai na mesma hora (ou
 *   numa anterior à última conhecida) e não muda nada. A rajada em outra hora segue a regra de reincidência do
 *   GuardDuty (`FindingStore.recur`): com o achado ainda não triado, só a versão avança; com ele já triado, vira um
 *   achado novo, ligado ao original. É no máximo um achado em aberto por regra, conta e endereço.
 * O horário é o do tráfego, e não o do alerta (que muda a cada leitura). Sem o endereço ou o horário no formato, o
 * alerta fica sem id nativo, e a chave usa o `id` do alerta.
 */
const flowCorrelationSchema = z
  .object({ srcaddr: ipSchema, start: eventTimeSchema })
  .transform(({ srcaddr, start }) => ({ nativeId: srcaddr, findingId: srcaddr, lastSeenAt: hourOf(start) }));

/** O nome e o id da Web ACL no ARN dela (`…:regional/webacl/<nome>/<id>` ou `…:global/webacl/<nome>/<id>`). */
const WEB_ACL_PATH = /:(?:regional|global)\/webacl\/([A-Za-z0-9_-]{1,128})\/([A-Za-z0-9-]{1,128})$/;

/**
 * A identidade de um alerta de injeção barrada pelo WAF (`WAF_INJECTION_RULES`), só com campos do registro:
 * - o achado é a regra, a conta, a **Web ACL** (nome e id, do ARN) e o **IP** da conexão que a AWS recebeu (nenhum dos
 *   dois vem de cabeçalho): a rajada do mesmo IP contra a mesma Web ACL é o mesmo achado, seja qual for a requisição;
 * - a versão é a **hora cheia** (UTC) do horário do registro (o do WAF, em milissegundos). Na mesma hora, a releitura e
 *   as requisições seguintes caem como duplicadas; em outra hora, seguem a regra de reincidência (`FindingStore.recur`).
 * Sem a Web ACL, o IP ou o horário no formato, vale a identidade da requisição (`NATIVE_ID`).
 */
const wafInjectionSchema = z
  .object({
    webaclId: z.string().max(2048).regex(WEB_ACL_PATH),
    timestamp: unsignedSchema(Number.MAX_SAFE_INTEGER),
    httpRequest: z.object({ clientIp: ipSchema }),
  })
  .transform(({ webaclId, timestamp, httpRequest }, context) => {
    const [, name = '', id = ''] = WEB_ACL_PATH.exec(webaclId) ?? [];
    const at = new Date(timestamp);
    if (Number.isNaN(at.getTime())) {
      context.issues.push({ code: 'custom', message: 'horário fora do formato', input: timestamp });
      return z.NEVER;
    }
    const nativeId = `${name}/${id}/${httpRequest.clientIp}`;
    return { nativeId, findingId: nativeId, lastSeenAt: hourOf(at.toISOString()) };
  });

function identityOf(
  source: AwsSource,
  ruleId: string,
  aws: Record<string, unknown>,
): NativeIdentity | undefined {
  if (source === 'waf' && WAF_INJECTION_RULES.includes(ruleId)) {
    const parsed = wafInjectionSchema.safeParse(aws);
    return parsed.success ? parsed.data : nativeIdOf(source, aws);
  }
  if (source !== 'vpc' || !VPC_FLOW_CORRELATION_RULES.includes(ruleId)) return nativeIdOf(source, aws);
  const parsed = flowCorrelationSchema.safeParse(aws);
  return parsed.success ? parsed.data : undefined;
}

/** O que sai de um achado do GuardDuty, seja qual for o caminho por onde ele chegou. */
export type GuardDutyAlertFields = Pick<
  WazuhAwsAlert,
  | 'nativeId'
  | 'findingId'
  | 'accounts'
  | 'region'
  | 'eventName'
  | 'awsSeverity'
  | 'lastSeenAt'
  | 'actor'
  | 'resource'
>;

/**
 * Os campos e a identidade de um achado do GuardDuty no formato do export para o S3 (o que o Wazuh grava em
 * `data.aws`), pelas mesmas regras do alerta do Wazuh. É por aqui que o achado lido pela API do GuardDuty (tarefa
 * `aws-findings`, `aws/findings/guardduty.ts`) ganha os mesmos campos e a mesma chave do que chega pelo bucket: um
 * caminho nunca duplica o outro.
 */
export function guardDutyAlertFields(aws: Record<string, unknown>): GuardDutyAlertFields {
  const details = guardDutyDetails(aws);
  const identity = nativeIdOf('guardduty', aws);
  return {
    nativeId: identity?.nativeId,
    findingId: identity?.findingId,
    accounts: accountsOf('guardduty', aws),
    region: details.region,
    eventName: details.eventName,
    awsSeverity: details.awsSeverity,
    lastSeenAt: details.lastSeenAt,
    actor: details.actor ?? {},
    resource: details.resource,
  };
}

/** Valida o documento do indexer e extrai o que a API usa. Nunca lança: o que não serve vira um motivo. */
export function parseWazuhAlert(document: unknown): ParsedAlert {
  const envelope = envelopeSchema.safeParse(document);
  if (!envelope.success) {
    const id = matching(at(document, 'id'), ALERT_ID, 128) ?? null;
    return { ok: false, reason: 'invalid_alert', id };
  }
  const { id, rule, data } = envelope.data;
  const aws = data?.aws;
  if (data?.integration !== 'aws' || aws === undefined) {
    return { ok: false, reason: 'not_aws', id };
  }
  const timestamp = normalizeTimestamp(envelope.data.timestamp);
  const source = (AWS_SOURCES as readonly unknown[]).includes(aws['source'])
    ? (aws['source'] as AwsSource)
    : null;
  const bucket = matching(at(aws, 'log_info', 's3bucket'), BUCKET);
  if (timestamp === null || source === null || bucket === undefined) {
    return { ok: false, reason: 'invalid_alert', id };
  }

  const details = DETAILS[source](aws);
  const identity = identityOf(source, rule.id, aws);
  return {
    ok: true,
    alert: {
      id,
      nativeId: identity?.nativeId,
      findingId: identity?.findingId,
      timestamp,
      rule: {
        id: rule.id,
        level: rule.level,
        description: rule.description,
        groups: rule.groups,
        mitre: {
          ids: rule.mitre?.id ?? [],
          tactics: rule.mitre?.tactic ?? [],
          techniques: rule.mitre?.technique ?? [],
        },
      },
      source,
      bucket,
      accounts: accountsOf(source, aws),
      region: details.region,
      eventName: details.eventName,
      awsSeverity: details.awsSeverity,
      lastSeenAt: identity?.lastSeenAt ?? details.lastSeenAt,
      actor: details.actor ?? {},
      resource: details.resource,
      ...(details.change && { change: details.change }),
    },
  };
}
