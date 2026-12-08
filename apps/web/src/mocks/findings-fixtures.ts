import {
  type FindingDetail,
  findingDetailSchema,
  type FindingSeverity,
  type FindingSource,
  type FindingStatus,
} from '@verax/shared';
import { DEMO_ACCOUNTS, DEMO_TENANTS } from './fixtures';

/**
 * Achados fictícios da demonstração, coerentes com a Torre: o cliente Alfa tem exatamente 5 achados altos ou
 * críticos novos fora de incidente, e grupos de achados que formam os incidentes (mesma chave, mesmo IP, mesma
 * instância). Endereços IP das faixas reservadas para documentação (RFC 5737) e IDs de exemplo da AWS. O Alfa tem
 * também dois achados de um agente do Wazuh numa instância dele (origem `agent:001`, a `api-producao-01`) e quatro de ataques
 * web, dos logs de um balanceador (o `api-alb`, que está alertando).
 */

/** O agente do Wazuh da instância `api-producao-01` do Alfa (o mesmo da tela Agentes). */
export const DEMO_AGENT_ORIGIN = 'agent:001';

export const DEMO_INCIDENTS = {
  chaveComprometida: '018f2c1e-0000-7000-8000-0000000a0001',
  forcaBrutaSsh: '018f2c1e-0000-7000-8000-0000000a0002',
  ataqueWaf: '018f2c1e-0000-7000-8000-0000000a0003',
  /** Desfeito (alertas a validar desde 17/11/2026): o id fica só para os links de antes. */
  bucketPublico: '018f2c1e-0000-7000-8000-0000000a0004',
  /** Desfeito (alertas a validar desde 17/11/2026): o id fica só para os links de antes. */
  portaSsh: '018f2c1e-0000-7000-8000-0000000a0005',
  /** Desfeito (alertas a validar desde 17/11/2026): o id fica só para os links de antes. */
  loginSemMfa: '018f2c1e-0000-7000-8000-0000000a0006',
  /** Desfeito (alertas a validar desde 17/11/2026): o id fica só para os links de antes. */
  betaWaf: '018f2c1e-0000-7000-8000-0000000b0001',
  betaLogin: '018f2c1e-0000-7000-8000-0000000b0002',
  /** Crítico resolvido sem a orientação da Verax: o prazo de 4 horas úteis venceu (prazo de orientação, 08/12/2026). */
  rootSemOrientacao: '018f2c1e-0000-7000-8000-0000000a0007',
  /** Crítico resolvido com a orientação registrada dentro do prazo. */
  guardDutyOrientado: '018f2c1e-0000-7000-8000-0000000a0008',
} as const;

/** Há quanto tempo (min) chegaram os alertas dos dois críticos resolvidos do prazo de orientação. */
export const DEMO_GUIDANCE_MINUTES_AGO = { atrasado: 9 * 24 * 60, cumprido: 13 * 24 * 60 } as const;

/** Um alerta fictício, com o tempo contado para trás a partir de agora. */
export interface DemoFindingTemplate {
  title: string;
  source: FindingSource;
  severity: FindingSeverity;
  status: FindingStatus;
  minutesAgo: number;
  ruleId: string;
  ruleLevel: number;
  eventName?: string;
  region?: string;
  resource?: string;
  user?: string;
  userType?: string;
  accessKeyId?: string;
  ip?: string;
  tactics?: string[];
  techniques?: string[];
  incident?: string;
  account?: string;
  comments?: { author: string; body: string; minutesAgo: number }[];
}

// Chaves fictícias com prefixo DEMO: o formato real (AKIA/ASIA) é barrado pela varredura do bundle
// (scripts/scan-bundle.mjs), e a demonstração publica estes dados no painel.
const KEY = 'DEMO3QX7Z2KD9WLB5N8R';
const ATTACKER = '198.51.100.23';
/** A conta de serviço de deploy do projeto fictício da GCP do Alfa. */
const GCP_DEPLOY = 'deploy@loja-alfa-demo.iam.gserviceaccount.com';

const ALFA_FINDINGS: DemoFindingTemplate[] = [
  {
    title: 'Tentativa de desligar a trilha do CloudTrail',
    source: 'cloudtrail',
    severity: 'critical',
    status: 'investigating',
    minutesAgo: 25,
    ruleId: '80255',
    ruleLevel: 12,
    eventName: 'StopLogging',
    region: 'us-east-1',
    resource: 'arn:aws:cloudtrail:us-east-1:111122223333:trail/trilha-principal',
    user: 'deploy-bot',
    userType: 'IAMUser',
    accessKeyId: KEY,
    ip: ATTACKER,
    tactics: ['Defense Evasion'],
    techniques: ['T1562.008'],
    incident: DEMO_INCIDENTS.chaveComprometida,
    comments: [
      {
        author: 'Equipe Verax',
        body: 'O deploy-bot não tem motivo para mexer na trilha. Chave desativada às 12:41; investigando a origem.',
        minutesAgo: 18,
      },
    ],
  },
  {
    title: 'Nova chave de acesso criada para usuário com perfil administrador',
    source: 'cloudtrail',
    severity: 'high',
    status: 'new',
    minutesAgo: 35,
    ruleId: '80256',
    ruleLevel: 10,
    eventName: 'CreateAccessKey',
    region: 'us-east-1',
    resource: 'arn:aws:iam::111122223333:user/admin-financeiro',
    user: 'deploy-bot',
    userType: 'IAMUser',
    accessKeyId: KEY,
    ip: ATTACKER,
    tactics: ['Persistence'],
    techniques: ['T1098.001'],
    incident: DEMO_INCIDENTS.chaveComprometida,
  },
  {
    title: 'Credencial da AWS usada a partir de um IP fora da rede da empresa',
    source: 'guardduty',
    severity: 'high',
    status: 'new',
    minutesAgo: 40,
    ruleId: '80301',
    ruleLevel: 10,
    eventName: 'UnauthorizedAccess:IAMUser/MaliciousIPCaller',
    region: 'us-east-1',
    user: 'deploy-bot',
    userType: 'IAMUser',
    accessKeyId: KEY,
    ip: ATTACKER,
    tactics: ['Initial Access'],
    techniques: ['T1078.004'],
    incident: DEMO_INCIDENTS.chaveComprometida,
  },
  {
    title: 'Login do usuário root no console',
    source: 'cloudtrail',
    severity: 'high',
    status: 'new',
    minutesAgo: 120,
    ruleId: '80253',
    ruleLevel: 10,
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    user: 'root',
    userType: 'Root',
    ip: '203.0.113.50',
    tactics: ['Privilege Escalation', 'Initial Access'],
    techniques: ['T1078.004'],
  },
  {
    title: 'Tentativa de desativar o GuardDuty',
    source: 'cloudtrail',
    severity: 'high',
    status: 'new',
    minutesAgo: 150,
    ruleId: '80259',
    ruleLevel: 10,
    eventName: 'DeleteDetector',
    region: 'sa-east-1',
    resource: 'detector/12abc34d567e8fa901bc2d34e56789f0',
    user: 'joao.lima',
    userType: 'IAMUser',
    ip: '203.0.113.12',
    tactics: ['Defense Evasion'],
    techniques: ['T1562.001'],
  },
  {
    title: 'Grupo de log do CloudWatch apagado',
    source: 'cloudtrail',
    severity: 'high',
    status: 'new',
    minutesAgo: 210,
    ruleId: '80262',
    ruleLevel: 10,
    eventName: 'DeleteLogGroup',
    region: 'sa-east-1',
    resource: '/aws/lambda/pagamentos',
    user: 'joao.lima',
    userType: 'IAMUser',
    ip: '203.0.113.12',
    tactics: ['Defense Evasion'],
    techniques: ['T1070'],
  },
  {
    title: 'Usuário IAM criado com a política AdministratorAccess',
    source: 'cloudtrail',
    severity: 'high',
    status: 'new',
    minutesAgo: 300,
    ruleId: '80257',
    ruleLevel: 10,
    eventName: 'AttachUserPolicy',
    region: 'us-east-1',
    resource: 'arn:aws:iam::111122223333:user/suporte-temporario',
    user: 'ana.souza',
    userType: 'IAMUser',
    ip: '203.0.113.10',
    tactics: ['Persistence', 'Privilege Escalation'],
    techniques: ['T1136.003', 'T1098'],
  },
  {
    title: 'Instância consultando domínio de mineração de criptomoeda',
    source: 'guardduty',
    severity: 'high',
    status: 'new',
    minutesAgo: 480,
    ruleId: '80301',
    ruleLevel: 10,
    eventName: 'CryptoCurrency:EC2/BitcoinTool.B!DNS',
    region: 'sa-east-1',
    resource: 'i-0f1e2d3c4b5a69788',
    tactics: ['Impact'],
    techniques: ['T1496'],
  },
  {
    title: 'Força bruta SSH contra instância',
    source: 'guardduty',
    severity: 'high',
    status: 'investigating',
    minutesAgo: 190,
    ruleId: '80301',
    ruleLevel: 10,
    eventName: 'UnauthorizedAccess:EC2/SSHBruteForce',
    region: 'sa-east-1',
    resource: 'i-0a1b2c3d4e5f67890',
    ip: '192.0.2.77',
    tactics: ['Credential Access'],
    techniques: ['T1110'],
    incident: DEMO_INCIDENTS.forcaBrutaSsh,
  },
  {
    title: 'Força bruta SSH contra instância',
    source: 'guardduty',
    severity: 'medium',
    status: 'investigating',
    minutesAgo: 250,
    ruleId: '80300',
    ruleLevel: 7,
    eventName: 'UnauthorizedAccess:EC2/SSHBruteForce',
    region: 'sa-east-1',
    resource: 'i-0a1b2c3d4e5f67890',
    ip: '192.0.2.77',
    tactics: ['Credential Access'],
    techniques: ['T1110'],
    incident: DEMO_INCIDENTS.forcaBrutaSsh,
  },
  {
    title: 'WAF bloqueou rajada de tentativas de SQL injection',
    source: 'waf',
    severity: 'high',
    status: 'new',
    minutesAgo: 50,
    ruleId: '80410',
    ruleLevel: 10,
    eventName: 'AWS-AWSManagedRulesSQLiRuleSet',
    region: 'sa-east-1',
    resource: 'arn:aws:wafv2:sa-east-1:111122223333:regional/webacl/api-publica/a1b2c3d4',
    ip: '192.0.2.200',
    tactics: ['Initial Access'],
    techniques: ['T1190'],
    incident: DEMO_INCIDENTS.ataqueWaf,
  },
  {
    title: 'WAF bloqueou tentativa de cross-site scripting',
    source: 'waf',
    severity: 'medium',
    status: 'new',
    minutesAgo: 55,
    ruleId: '80402',
    ruleLevel: 7,
    eventName: 'AWS-AWSManagedRulesCommonRuleSet',
    region: 'sa-east-1',
    resource: 'arn:aws:wafv2:sa-east-1:111122223333:regional/webacl/api-publica/a1b2c3d4',
    ip: '192.0.2.200',
    tactics: ['Initial Access'],
    techniques: ['T1190'],
    incident: DEMO_INCIDENTS.ataqueWaf,
  },
  {
    title: 'WAF bloqueou varredura de caminhos administrativos',
    source: 'waf',
    severity: 'medium',
    status: 'new',
    minutesAgo: 70,
    ruleId: '80402',
    ruleLevel: 7,
    eventName: 'AWS-AWSManagedRulesAdminProtectionRuleSet',
    region: 'sa-east-1',
    resource: 'arn:aws:wafv2:sa-east-1:111122223333:regional/webacl/api-publica/a1b2c3d4',
    ip: '192.0.2.200',
    tactics: ['Discovery'],
    techniques: ['T1595.003'],
    incident: DEMO_INCIDENTS.ataqueWaf,
  },
  {
    title: 'Política de bucket alterada para permitir leitura pública',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'new',
    minutesAgo: 600,
    ruleId: '80270',
    ruleLevel: 8,
    eventName: 'PutBucketPolicy',
    region: 'sa-east-1',
    resource: 'loja-exemplo-relatorios',
    user: 'carlos.dev',
    userType: 'IAMUser',
    ip: '203.0.113.31',
    tactics: ['Exfiltration'],
    techniques: ['T1537'],
  },
  {
    title: 'Bloqueio de acesso público removido do bucket',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'new',
    minutesAgo: 605,
    ruleId: '80271',
    ruleLevel: 8,
    eventName: 'DeletePublicAccessBlock',
    region: 'sa-east-1',
    resource: 'loja-exemplo-relatorios',
    user: 'carlos.dev',
    userType: 'IAMUser',
    ip: '203.0.113.31',
    tactics: ['Defense Evasion'],
    techniques: ['T1562'],
  },
  {
    title: 'Grupo de segurança liberou a porta 22 para a internet',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'investigating',
    minutesAgo: 360,
    ruleId: '80275',
    ruleLevel: 8,
    eventName: 'AuthorizeSecurityGroupIngress',
    region: 'sa-east-1',
    resource: 'sg-0123456789abcdef0',
    user: 'joao.lima',
    userType: 'IAMUser',
    ip: '203.0.113.12',
    tactics: ['Defense Evasion'],
    techniques: ['T1562.007'],
  },
  {
    title: 'Login no console sem MFA',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'new',
    minutesAgo: 330,
    ruleId: '80254',
    ruleLevel: 7,
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    user: 'marcos.vendas',
    userType: 'IAMUser',
    ip: '203.0.113.44',
    tactics: ['Initial Access'],
    techniques: ['T1078.004'],
  },
  {
    title: 'Política de bucket alterada',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'legitimate',
    minutesAgo: 1_500,
    ruleId: '80270',
    ruleLevel: 8,
    eventName: 'PutBucketPolicy',
    region: 'sa-east-1',
    resource: 'loja-exemplo-imagens',
    user: 'ana.souza',
    userType: 'IAMUser',
    ip: '203.0.113.10',
    tactics: ['Exfiltration'],
    techniques: ['T1537'],
    comments: [
      {
        author: 'Ana Souza',
        body: 'Liberação de leitura para o CDN, combinada com o time de infraestrutura.',
        minutesAgo: 1_440,
      },
    ],
  },
  {
    title: 'Chamadas negadas por falta de permissão (AccessDenied) em sequência',
    source: 'cloudtrail',
    severity: 'low',
    status: 'new',
    minutesAgo: 95,
    ruleId: '80202',
    ruleLevel: 5,
    eventName: 'ListBuckets',
    region: 'us-east-1',
    user: 'relatorios-app',
    userType: 'AssumedRole',
    ip: '203.0.113.60',
    tactics: ['Discovery'],
    techniques: ['T1619'],
  },
  {
    title: 'Login no console com falha',
    source: 'cloudtrail',
    severity: 'low',
    status: 'resolved',
    minutesAgo: 2_880,
    ruleId: '80250',
    ruleLevel: 5,
    eventName: 'ConsoleLogin',
    region: 'us-east-1',
    user: 'maria.rh',
    userType: 'IAMUser',
    ip: '203.0.113.99',
    tactics: ['Credential Access'],
    techniques: ['T1110.001'],
    comments: [
      { author: 'Equipe Verax', body: 'Senha digitada errada; confirmado com a usuária.', minutesAgo: 2_800 },
    ],
  },
  {
    title: 'Chave de acesso usada de uma região incomum',
    source: 'cloudtrail',
    severity: 'low',
    status: 'new',
    minutesAgo: 1_000,
    ruleId: '80205',
    ruleLevel: 5,
    eventName: 'DescribeInstances',
    region: 'ap-southeast-2',
    user: 'backup-job',
    userType: 'IAMUser',
    accessKeyId: 'DEMO8HB4QP1TV6YC2J7F',
    ip: '203.0.113.70',
    tactics: ['Discovery'],
    techniques: ['T1580'],
    account: DEMO_ACCOUNTS.alfaHomologacao,
  },
  // Agente do Wazuh na instância api-producao-01 (alertas das instâncias do cliente).
  {
    title: 'Arquivo de sistema alterado: /etc/sudoers',
    source: 'wazuh_agent',
    severity: 'medium',
    status: 'new',
    minutesAgo: 140,
    ruleId: '550',
    ruleLevel: 7,
    eventName: 'syscheck_integrity_changed',
    resource: 'host:api-producao-01',
    tactics: ['Impact'],
    techniques: ['T1565.001'],
    account: DEMO_AGENT_ORIGIN,
  },
  {
    title: 'Tentativa de login no SSH com usuário inexistente',
    source: 'wazuh_agent',
    severity: 'low',
    status: 'new',
    minutesAgo: 165,
    ruleId: '5710',
    ruleLevel: 5,
    eventName: 'sshd',
    resource: 'host:api-producao-01',
    user: 'admin',
    ip: '198.51.100.88',
    tactics: ['Credential Access'],
    techniques: ['T1110.001'],
    account: DEMO_AGENT_ORIGIN,
  },
  // Auditoria do projeto da GCP (lida do Pub/Sub pelo nó), antes de as leituras começarem a falhar.
  {
    title: 'Conta de serviço recebeu o papel Editor no projeto',
    source: 'gcp_audit',
    severity: 'medium',
    status: 'new',
    minutesAgo: 205,
    ruleId: '100',
    ruleLevel: 8,
    eventName: 'SetIamPolicy',
    region: 'global',
    resource: 'projects/loja-alfa-demo',
    user: GCP_DEPLOY,
    userType: 'serviceAccount',
    ip: '203.0.113.15',
    tactics: ['Privilege Escalation'],
    techniques: ['T1098.003'],
    account: DEMO_ACCOUNTS.alfaGcp,
  },
  {
    title: 'Chave criada para conta de serviço',
    source: 'gcp_audit',
    severity: 'medium',
    status: 'new',
    minutesAgo: 520,
    ruleId: '100',
    ruleLevel: 8,
    eventName: 'google.iam.admin.v1.CreateServiceAccountKey',
    region: 'global',
    resource: 'projects/loja-alfa-demo/serviceAccounts/relatorios@loja-alfa-demo.iam.gserviceaccount.com',
    user: GCP_DEPLOY,
    userType: 'serviceAccount',
    ip: '203.0.113.15',
    tactics: ['Persistence'],
    techniques: ['T1098.001'],
    account: DEMO_ACCOUNTS.alfaGcp,
  },
  {
    title: 'Regra de firewall da VPC alterada',
    source: 'gcp_audit',
    severity: 'low',
    status: 'new',
    minutesAgo: 940,
    ruleId: '100',
    ruleLevel: 5,
    eventName: 'v1.compute.firewalls.patch',
    region: 'global',
    resource: 'projects/loja-alfa-demo/global/firewalls/permitir-interno',
    user: GCP_DEPLOY,
    userType: 'serviceAccount',
    ip: '203.0.113.15',
    tactics: ['Defense Evasion'],
    techniques: ['T1562.007'],
    account: DEMO_ACCOUNTS.alfaGcp,
  },
  // Ataques web vistos nos logs dos balanceadores (a evidência está em `finding-evidence.ts`). No fim da lista: o ID de cada
  // achado sai da posição dele.
  {
    title: 'Força bruta numa rota de login por um mesmo endereço',
    source: 'alb',
    severity: 'high',
    status: 'investigating',
    minutesAgo: 235,
    ruleId: '990405',
    ruleLevel: 10,
    eventName: '447 falhas em 448 tentativas de login em 15 min',
    region: 'sa-east-1',
    resource: 'alb:app/api-alb/50dc6c495c0c9101',
    ip: '192.0.2.61',
    tactics: ['Credential Access'],
    techniques: ['T1110'],
  },
  {
    title: 'Sondagem de caminhos sensíveis por um mesmo endereço',
    source: 'alb',
    severity: 'medium',
    status: 'new',
    minutesAgo: 128,
    ruleId: '990402',
    ruleLevel: 7,
    eventName: '88 sondas a caminhos sensíveis (5 famílias) em 15 min',
    region: 'sa-east-1',
    resource: 'alb:app/api-alb/50dc6c495c0c9101',
    ip: '192.0.2.94',
    tactics: ['Reconnaissance'],
    techniques: ['T1595.003'],
  },
  {
    title: 'Varredura oportunista contra o balanceador (resumo do dia)',
    source: 'alb',
    severity: 'low',
    status: 'new',
    minutesAgo: 420,
    ruleId: '990400',
    ruleLevel: 4,
    eventName: '47 endereços no dia: 731 sondas, 118 requisições de ferramenta, 402 recusas de enumeração',
    region: 'sa-east-1',
    resource: 'alb:app/api-alb/50dc6c495c0c9101',
    tactics: ['Reconnaissance'],
    techniques: ['T1595'],
  },
  {
    title: 'Força bruta distribuída numa rota de login',
    source: 'alb',
    severity: 'high',
    status: 'resolved',
    minutesAgo: 41 * 24 * 60,
    ruleId: '990407',
    ruleLevel: 10,
    eventName: 'cerca de 1905 falhas de login de 212 endereços, até 20 cada um, em 15 min',
    region: 'sa-east-1',
    resource: 'alb:app/api-alb/50dc6c495c0c9101',
    tactics: ['Credential Access'],
    techniques: ['T1110'],
    comments: [
      {
        author: 'Equipe Verax',
        body: 'Limite por endereço ligado no WAF e senha trocada nas contas com sucesso.',
        minutesAgo: 41 * 24 * 60 - 90,
      },
    ],
  },
  // Os dois críticos resolvidos do prazo de orientação (08/12/2026): um sem orientação (atrasado), um orientado no prazo.
  {
    title: 'Chave de acesso criada para o usuário root',
    source: 'cloudtrail',
    severity: 'critical',
    status: 'resolved',
    minutesAgo: DEMO_GUIDANCE_MINUTES_AGO.atrasado,
    ruleId: '80260',
    ruleLevel: 12,
    eventName: 'CreateAccessKey',
    region: 'us-east-1',
    user: 'root',
    userType: 'Root',
    ip: '203.0.113.45',
    tactics: ['Persistence'],
    techniques: ['T1098.001'],
    incident: DEMO_INCIDENTS.rootSemOrientacao,
  },
  {
    title: 'Detector do GuardDuty apagado',
    source: 'cloudtrail',
    severity: 'critical',
    status: 'resolved',
    minutesAgo: DEMO_GUIDANCE_MINUTES_AGO.cumprido,
    ruleId: '80261',
    ruleLevel: 12,
    eventName: 'DeleteDetector',
    region: 'sa-east-1',
    resource: 'arn:aws:guardduty:sa-east-1:111122223333:detector/demo0guardduty0alfa',
    user: 'ops-temporario',
    userType: 'IAMUser',
    ip: '203.0.113.46',
    tactics: ['Defense Evasion'],
    techniques: ['T1562.001'],
    incident: DEMO_INCIDENTS.guardDutyOrientado,
  },
];

const BETA_FINDINGS: DemoFindingTemplate[] = [
  {
    title: 'Login no console sem MFA',
    source: 'cloudtrail',
    severity: 'medium',
    status: 'resolved',
    minutesAgo: 2_000,
    ruleId: '80254',
    ruleLevel: 7,
    eventName: 'ConsoleLogin',
    region: 'sa-east-1',
    user: 'paulo.ti',
    userType: 'IAMUser',
    ip: '203.0.113.80',
    tactics: ['Initial Access'],
    techniques: ['T1078.004'],
    account: DEMO_ACCOUNTS.beta,
    incident: DEMO_INCIDENTS.betaLogin,
  },
  {
    title: 'WAF bloqueou tentativa de cross-site scripting',
    source: 'waf',
    severity: 'medium',
    status: 'new',
    minutesAgo: 400,
    ruleId: '80402',
    ruleLevel: 7,
    eventName: 'AWS-AWSManagedRulesCommonRuleSet',
    region: 'sa-east-1',
    resource: 'arn:aws:wafv2:sa-east-1:777788889999:regional/webacl/site/e5f6a7b8',
    ip: '192.0.2.150',
    tactics: ['Initial Access'],
    techniques: ['T1190'],
    account: DEMO_ACCOUNTS.beta,
  },
  {
    title: 'Login no console com falha',
    source: 'cloudtrail',
    severity: 'low',
    status: 'new',
    minutesAgo: 600,
    ruleId: '80250',
    ruleLevel: 5,
    eventName: 'ConsoleLogin',
    region: 'sa-east-1',
    user: 'paulo.ti',
    userType: 'IAMUser',
    ip: '203.0.113.80',
    tactics: ['Credential Access'],
    techniques: ['T1110.001'],
    account: DEMO_ACCOUNTS.beta,
  },
];

const id = (prefix: number, index: number): string =>
  `018f2c1e-0000-7000-8000-${(prefix * 0x1000 + index + 1).toString(16).padStart(12, '0')}`;

const iso = (now: Date, minutes: number): string => new Date(now.getTime() - minutes * 60_000).toISOString();

function rawEvent(t: DemoFindingTemplate, account: string, at: string): Record<string, unknown> {
  if (t.source === 'wazuh_agent') {
    // O alerta do agente como o indexer o guarda, já sem o log bruto (o detalhe tira o `full_log`).
    const host = (t.resource ?? '').replace(/^host:/, '');
    return {
      timestamp: at,
      agent: { id: account.replace(/^agent:/, ''), name: host },
      rule: { id: t.ruleId, level: t.ruleLevel, description: t.title },
      decoder: { name: t.eventName },
      ...(t.eventName === 'sshd'
        ? { location: '/var/log/auth.log', data: { srcip: t.ip, srcuser: t.user } }
        : { location: 'syscheck', syscheck: { path: '/etc/sudoers', event: 'modified' } }),
    };
  }
  if (t.source === 'guardduty') {
    return {
      schemaVersion: '2.0',
      accountId: account,
      region: t.region,
      type: t.eventName,
      severity: t.severity === 'critical' ? 9 : t.severity === 'high' ? 8 : 5,
      updatedAt: at,
      resource: t.resource
        ? { resourceType: 'Instance', instanceDetails: { instanceId: t.resource } }
        : { resourceType: 'AccessKey', accessKeyDetails: { userName: t.user, accessKeyId: t.accessKeyId } },
      service: { action: { networkConnectionAction: { remoteIpDetails: { ipAddressV4: t.ip } } }, count: 37 },
    };
  }
  if (t.source === 'gcp_audit') {
    // A entrada do Cloud Audit Logs como chega pelo Pub/Sub, só com os campos que o detalhe mostra.
    return {
      timestamp: at,
      logName: `projects/${account}/logs/cloudaudit.googleapis.com%2Factivity`,
      resource: { type: 'project', labels: { project_id: account } },
      protoPayload: {
        methodName: t.eventName,
        resourceName: t.resource,
        authenticationInfo: { principalEmail: t.user },
        requestMetadata: { callerIp: t.ip },
      },
      severity: 'NOTICE',
    };
  }
  if (t.source === 'inspector' || t.source === 'security_hub') {
    // O achado como a API da AWS o entrega, só com os campos que o detalhe mostra.
    return {
      awsAccountId: account,
      updatedAt: at,
      title: t.title,
      severity: t.severity.toUpperCase(),
      ...(t.source === 'inspector' ? { vulnerabilityId: t.eventName } : { controlId: t.eventName }),
      resources: [{ id: t.resource, region: t.region }],
    };
  }
  if (t.source === 'waf') {
    return {
      timestamp: Date.parse(at),
      webaclId: t.resource,
      action: 'BLOCK',
      terminatingRuleId: t.eventName,
      httpRequest: {
        clientIp: t.ip,
        country: 'NL',
        httpMethod: 'GET',
        uri: '/api/produtos',
        args: "busca=1' OR '1'='1",
        headers: [{ name: 'user-agent', value: 'sqlmap/1.8' }],
      },
    };
  }
  return {
    eventVersion: '1.10',
    eventTime: at,
    eventSource: 'iam.amazonaws.com',
    eventName: t.eventName,
    awsRegion: t.region,
    sourceIPAddress: t.ip,
    userAgent: 'aws-cli/2.17.0 Python/3.12',
    userIdentity: { type: t.userType, userName: t.user, accessKeyId: t.accessKeyId, accountId: account },
    requestParameters: t.resource ? { resource: t.resource } : null,
    recipientAccountId: account,
  };
}

export function buildDemoFindings(
  templates: readonly DemoFindingTemplate[],
  prefix: number,
  defaultAccount: string,
  now: Date,
): FindingDetail[] {
  return templates.map((t, index) => {
    const account = t.account ?? defaultAccount;
    const occurredAt = iso(now, t.minutesAgo);
    const comments = (t.comments ?? []).map((comment, position) => ({
      id: id(prefix + 8, index * 10 + position),
      author: { id: `demo-${comment.author}`, name: comment.author },
      body: comment.body,
      createdAt: iso(now, comment.minutesAgo),
    }));
    return findingDetailSchema.parse({
      id: id(prefix, index),
      accountId: account,
      occurredAt,
      severity: t.severity,
      status: t.status,
      title: t.title,
      source: t.source,
      eventName: t.eventName ?? null,
      region: t.region ?? null,
      resource: t.resource ?? null,
      actor: {
        user: t.user ?? null,
        type: t.userType ?? null,
        accessKeyId: t.accessKeyId ?? null,
        ip: t.ip ?? null,
      },
      mitreTactics: t.tactics ?? [],
      incidentId: t.incident ?? null,
      commentCount: comments.length,
      ruleId: t.ruleId,
      ruleLevel: t.ruleLevel,
      mitreTechniques: t.techniques ?? [],
      comments,
      // Dos logs do ALB, nenhuma linha fica guardada: o que há é a evidência.
      rawEvent: t.minutesAgo > 90 * 24 * 60 || t.source === 'alb' ? null : rawEvent(t, account, occurredAt),
    });
  });
}

/** Achados de cada cliente fictício, do mais recente ao mais antigo. */
export function demoFindings(now: Date = new Date()): Map<string, FindingDetail[]> {
  const [alfa, beta] = DEMO_TENANTS.map((tenant) => tenant.id);
  const byDate = (a: FindingDetail, b: FindingDetail) => b.occurredAt.localeCompare(a.occurredAt);
  return new Map([
    [alfa ?? '', buildDemoFindings(ALFA_FINDINGS, 1, DEMO_ACCOUNTS.alfaProducao, now).sort(byDate)],
    [beta ?? '', buildDemoFindings(BETA_FINDINGS, 2, DEMO_ACCOUNTS.beta, now).sort(byDate)],
  ]);
}
