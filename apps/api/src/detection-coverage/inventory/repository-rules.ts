import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { awsAlertMitre } from '../../alerts/aws-mitre.js';
import { AWS_RULE_TITLES } from '../../alerts/aws-rule-titles.js';
import type { FindingSource } from '@verax/shared';
import { DEFAULT_SYNC_SETTINGS } from '../../alerts/sync-query.js';
import { AWS_FINDING_RULES } from '../../aws/findings/finding-rules.js';
import { GUARDDUTY_PORT_PROBE, guardDutyWazuhRule } from '../../aws/findings/finding-keys.js';
import { HOST_LOGIN_RULES } from '../../cases/case-key.js';
import { CLOUDFLARE_RULES } from '../../cloudflare/cloudflare-rules.js';
import { CLOUDFLARE_SECURITY_RULES } from '../../cloudflare/cloudflare-security-rules.js';
import {
  builtinRuleFingerprint,
  managerImageOf,
  moduleClosure,
  relayRuleFingerprint,
  workerRuleFingerprint,
  xmlRuleFingerprints,
  xmlRules,
  type WorkerRuleMetadata,
} from './rule-fingerprints.js';
import { GCP_RULES } from '../../gcp/gcp-rules.js';
import { WEB_RULES } from '../../weblogs/rules.js';
import { DETECTION_RULE_LEVEL_MAX } from '@verax/shared';
import {
  IOC_FINDING_RULE,
  IOC_FINDING_SOURCES,
  IOC_JA4_RULE,
  SHARED_FINDING_RULE,
  SHARED_RULE_LEVELS,
  TENANT_RULES,
} from '../../detection-rules/tenant-rules.js';
import { WAF_INSIGHTS_RULES } from '../../waf-insights/rules.js';

/**
 * O inventário das regras de detecção do repositório (Cobertura de detecção, UC-1): o que o catálogo
 * (`detections/catalog/`) tem de cobrir, com o MITRE que o código mapeia e a fingerprint atual de cada regra.
 */

/** A raiz do repositório: daqui (`apps/api/src` ou `apps/api/dist`, `detection-coverage/inventory/`), cinco acima. */
export const REPO_ROOT = new URL('../../../../../', import.meta.url);
const RULES_DIR = 'infra/wazuh/config/manager/rules/';

/** O que já foi lido do repositório neste processo: o fecho dos imports de cada família relê os mesmos módulos. */
const repoFiles = new Map<string, string | undefined>();

/** Lê um arquivo do repositório pelo caminho relativo à raiz (com `/`); `undefined` se não existe. */
export function readRepoFile(path: string): string | undefined {
  if (repoFiles.has(path)) return repoFiles.get(path);
  const url = new URL(path, REPO_ROOT);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- arquivo do repositório, no build; nunca do request
  const text = existsSync(url) ? readFileSync(url, 'utf8') : undefined;
  repoFiles.set(path, text);
  return text;
}

export type RuleOrigin = 'wazuh-verax' | 'wazuh-builtin' | 'worker' | 'provider';

export interface RepositoryRule {
  id: string;
  origin: RuleOrigin;
  /** A fonte do achado (`logSource`). */
  source: FindingSource;
  /**
   * Só nas regras cujo achado leva a fonte de outro (990602 e 990605, o endereço de IOC num alerta): todas as fontes que
   * ele pode ter. Sem a lista, só `source`.
   */
  sources?: readonly FindingSource[];
  /** O nível, quando o código o fixa (as regras do ALB e dos provedores têm o nível dado na hora). */
  level?: number;
  /** Pode virar achado: nível igual ou acima do mínimo do sync (as regras XML) ou regra que o código grava. */
  findable: boolean;
  /** O MITRE que o código mapeia para a regra (o XML só traz técnicas; o Wazuh completa a tática na hora). */
  tactics: readonly string[];
  techniques: readonly string[];
  fingerprint: string;
}

/**
 * Regras de fábrica do Wazuh nos agentes que o código diz virarem achado (nível 7 ou mais), além das de login de
 * `HOST_LOGIN_RULES`: o arquivo alterado ou apagado (550 e 553), o pacote instalado (2902) e a checagem do SCA com falha
 * (19007), conforme `AGENT_MIN_LEVEL` em `apps/api/src/alerts/sync-query.ts`.
 */
export const AGENT_RULES_NAMED_IN_CODE = ['550', '553', '2902', '19007'] as const;

/**
 * O maior nível de cada regra do ALB. A tabela `WEB_RULES` não tem nível: ele é dado na contagem, em
 * `apps/api/src/weblogs/rules.ts` (o resumo do dia, 990400, em `digest.ts`; as de abuso de API, 990408 a 990412, em
 * `api-rules.ts`, que está no fecho de imports de `rules.ts` e entra na fingerprint). Copiado daqui só para conferir a
 * severidade dos cenários; não entra na fingerprint (o texto daqueles módulos já entra).
 */
const WEB_RULE_MAX_LEVEL: Readonly<Record<string, number>> = {
  '990400': 4,
  '990401': 7,
  '990402': 7,
  '990403': 10,
  '990404': 10,
  '990405': 10,
  '990406': 12,
  '990407': 10,
  '990408': 10,
  '990409': 10,
  '990410': 10,
  '990411': 10,
  '990412': 10,
};

/** Os módulos de cada família de regras do worker (a entrada do fecho da fingerprint). */
const WORKER_MODULES = {
  gcp: 'apps/api/src/gcp/gcp-rules.ts',
  cloudflareAudit: 'apps/api/src/cloudflare/cloudflare-rules.ts',
  cloudflareSecurity: 'apps/api/src/cloudflare/cloudflare-security-rules.ts',
  web: 'apps/api/src/weblogs/rules.ts',
  awsApi: 'apps/api/src/aws/findings/finding-rules.ts',
  // O log do WAF lido de passagem: a tabela, as detecções e o achado.
  wafInsights: 'apps/api/src/waf-insights/rules.ts',
} as const;

/** Os módulos das regras do log do WAF (a tabela não importa as detecções; o fecho começa nos três). */
const WAF_INSIGHTS_MODULES = [
  WORKER_MODULES.wafInsights,
  'apps/api/src/waf-insights/detections.ts',
  'apps/api/src/waf-insights/draft.ts',
];

/**
 * As regras por cliente (990600 a 990602): o detector é do código, e a configuração é dado do banco. A fingerprint sai dos
 * módulos que contam e montam o achado; o nível é o maior que a regra do cliente pode ter (12), e o MITRE é o dela (nada
 * fixo no código). As da inteligência compartilhada (990604 e 990605) usam o mesmo detector com a lista gerenciada pela
 * Verax (`shared-intel/`): nível fixo no código e nenhum MITRE.
 */
const TENANT_RULE_MODULES = [
  'apps/api/src/detection-rules/tenant-rules.ts',
  'apps/api/src/weblogs/detections.ts',
  'apps/api/src/detection-rules/ioc-findings.ts',
  'apps/api/src/waf-insights/detections.ts',
  'apps/api/src/shared-intel/managed-list.ts',
];

/** Os módulos que montam o achado do GuardDuty pela API: a regra do Wazuh, a severidade e o MITRE pelo tipo. */
const GUARDDUTY_MODULES = ['apps/api/src/aws/findings/finding-keys.ts', 'apps/api/src/alerts/aws-mitre.ts'];

/** Todas as entradas de fecho de imports das fingerprints (o teste confere que nenhum fecho alcança o código gerado). */
export const FINGERPRINT_ENTRY_MODULES: readonly (readonly string[])[] = [
  ...Object.values(WORKER_MODULES).map((entry) => [entry]),
  WAF_INSIGHTS_MODULES,
  TENANT_RULE_MODULES,
  GUARDDUTY_MODULES,
];

export function managerImage(): string {
  return managerImageOf(readRepoFile('infra/wazuh/docker-compose.yml') ?? '');
}

export function xmlRuleFiles(): { name: string; text: string }[] {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- pasta fixa do repositório, no build
  return readdirSync(new URL(RULES_DIR, REPO_ROOT))
    .filter((name) => name.endsWith('.xml') || name.endsWith('.xml.tmpl'))
    .sort()
    .map((name) => ({ name, text: readRepoFile(`${RULES_DIR}${name}`) ?? '' }));
}

export function repositoryRules(): Map<string, RepositoryRule> {
  const image = managerImage();
  const rules = new Map<string, RepositoryRule>();
  const add = (rule: RepositoryRule) => {
    if (rules.has(rule.id)) throw new Error(`regra em duas origens: ${rule.id}`);
    rules.set(rule.id, rule);
  };

  // Regras XML da Verax (inclusive as correlações de fábrica sobrescritas e o modelo do papel de leitura).
  const files = xmlRuleFiles();
  const xmlFingerprints = xmlRuleFingerprints(files, image);
  const xmlSource = (file: string, id: string): FindingSource => {
    if (file === 'verax_aws_flow_rules.xml') return 'vpc_flow';
    // Os logs das aplicações chegam pelo CloudWatch Logs; a injeção barrada, pelo bucket do WAF.
    if (file === 'verax_app_rules.xml') return 'cloudwatch_logs';
    if (file === 'verax_aws_waf_rules.xml') return 'waf';
    return id === '80443' ? 'waf' : 'cloudtrail';
  };
  for (const { file, rule } of files.flatMap((item) =>
    xmlRules(item.text).map((rule) => ({ file: item.name, rule })),
  )) {
    // O mesmo caminho do alerta: o `<mitre>` da regra e, sem ele, o que `aws-mitre.ts` completa (a 80443).
    const mitre = awsAlertMitre({
      source: 'cloudtrail',
      eventName: undefined,
      rule: {
        id: rule.id,
        level: rule.level,
        description: '',
        groups: [],
        mitre: { ids: rule.techniques, tactics: [], techniques: [] },
      },
    });
    add({
      id: rule.id,
      origin: 'wazuh-verax',
      source: xmlSource(file, rule.id),
      level: rule.level,
      findable: rule.level >= DEFAULT_SYNC_SETTINGS.minLevel,
      tactics: mitre.tactics,
      techniques: mitre.techniques,
      fingerprint: xmlFingerprints.get(rule.id) ?? '',
    });
  }

  // Regras de fábrica do Wazuh que o código cita: o login com falha da AWS (título fixo), o login nas instâncias e as
  // dos agentes.
  const builtin: [string, FindingSource][] = [
    ...[...AWS_RULE_TITLES.keys()]
      .filter((id) => !rules.has(id))
      .map((id): [string, FindingSource] => [id, 'cloudtrail']),
    ...[...HOST_LOGIN_RULES, ...AGENT_RULES_NAMED_IN_CODE].map((id): [string, FindingSource] => [
      id,
      'wazuh_agent',
    ]),
  ];
  for (const [id, source] of builtin) {
    add({
      id,
      origin: 'wazuh-builtin',
      source,
      findable: true,
      tactics: [],
      techniques: [],
      fingerprint: builtinRuleFingerprint(id, image),
    });
  }

  // GuardDuty: a regra de fábrica que o achado leva pelo bucket e pela API. O MITRE sai do tipo de cada achado.
  const guardDutyModules = moduleClosure(GUARDDUTY_MODULES, readRepoFile);
  const guardDuty = new Set(
    [0, 5, 8].flatMap((severity) =>
      [undefined, GUARDDUTY_PORT_PROBE].map((action) => guardDutyWazuhRule(severity, action)),
    ),
  );
  for (const rule of [...guardDuty].sort((a, b) => a.id.localeCompare(b.id))) {
    if (rules.has(rule.id)) continue;
    add({
      id: rule.id,
      origin: 'provider',
      source: 'guardduty',
      level: rule.level,
      // Pela API, todo achado do GuardDuty é gravado, qualquer que seja o nível da regra.
      findable: true,
      tactics: [],
      techniques: [],
      fingerprint: relayRuleFingerprint(rule.id, image, guardDutyModules),
    });
  }

  // Regras do worker.
  const worker = (
    entry: string,
    origin: RuleOrigin,
    sourceOf: (id: string) => FindingSource,
    metas: readonly (WorkerRuleMetadata & {
      tactics?: readonly string[];
      techniques?: readonly string[];
      enabled?: boolean;
    })[],
  ) => {
    const modules = moduleClosure([entry], readRepoFile);
    for (const meta of metas) {
      add({
        id: meta.id,
        origin,
        source: sourceOf(meta.id),
        level: meta.level ?? WEB_RULE_MAX_LEVEL[meta.id],
        // Regra desligada no código não gera achado: não é cobertura.
        findable: meta.enabled !== false,
        tactics: meta.tactics ?? [],
        techniques: meta.techniques ?? [],
        fingerprint: workerRuleFingerprint(meta, modules),
      });
    }
  };
  worker(WORKER_MODULES.gcp, 'worker', () => 'gcp_audit', GCP_RULES);
  worker(WORKER_MODULES.cloudflareAudit, 'worker', () => 'cloudflare_audit', CLOUDFLARE_RULES);
  worker(WORKER_MODULES.cloudflareSecurity, 'worker', () => 'cloudflare_waf', CLOUDFLARE_SECURITY_RULES);
  worker(
    WORKER_MODULES.web,
    'worker',
    () => 'alb',
    Object.entries(WEB_RULES).map(([id, rule]) => ({ id, ...rule })),
  );
  // O log do WAF lido de passagem (990700 a 990705): o fecho da tabela, das detecções e do achado.
  const wafModules = moduleClosure(WAF_INSIGHTS_MODULES, readRepoFile);
  for (const [id, rule] of Object.entries(WAF_INSIGHTS_RULES)) {
    const meta = { id, ...rule };
    add({
      id,
      origin: 'worker',
      source: 'waf',
      level: rule.level,
      findable: true,
      tactics: rule.tactics,
      techniques: rule.techniques,
      fingerprint: workerRuleFingerprint(meta, wafModules),
    });
  }
  const awsApiSource = (id: string): FindingSource =>
    id.startsWith('99050') ? 'security_hub' : id.startsWith('99051') ? 'inspector' : 'access_analyzer';
  worker(WORKER_MODULES.awsApi, 'provider', awsApiSource, Object.values(AWS_FINDING_RULES));

  // As regras por cliente: o endereço de IOC num alerta leva a fonte do alerta (`IOC_FINDING_SOURCES`).
  const tenantModules = moduleClosure(TENANT_RULE_MODULES, readRepoFile);
  const sharedLevels: Readonly<Record<string, number>> = SHARED_RULE_LEVELS;
  for (const [id, rule] of Object.entries(TENANT_RULES)) {
    const level = sharedLevels[id] ?? DETECTION_RULE_LEVEL_MAX;
    const meta = { id, title: rule.title, level };
    add({
      id,
      origin: 'worker',
      source: 'alb',
      ...((id === IOC_FINDING_RULE || id === SHARED_FINDING_RULE) && {
        source: IOC_FINDING_SOURCES[0],
        sources: IOC_FINDING_SOURCES,
      }),
      // A impressão JA4 de uma lista de IOCs é procurada no log do WAF lido de passagem.
      ...(id === IOC_JA4_RULE && { source: 'waf' as const }),
      level,
      findable: true,
      tactics: [],
      techniques: [],
      fingerprint: workerRuleFingerprint(meta, tenantModules),
    });
  }
  return rules;
}
