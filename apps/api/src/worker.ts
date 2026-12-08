import { AWS_READER_AUDIENCE, awsBlockerRoleArn } from '@verax/shared';
import { type Logger, pino } from 'pino';
import { WazuhAgentsSync } from './agents/agents-sync.js';
import { AgentAlertSync } from './alerts/agent-alert-sync.js';
import {
  ALERT_EVENT_BACKFILL,
  ALERT_EVENT_BACKFILL_BUDGET_MS,
  ALERT_EVENT_BACKFILL_INTERVAL_MS,
  AlertEventBackfill,
} from './alerts/alert-event-backfill.js';
import { AlertSync } from './alerts/alert-sync.js';
import { CLOUDWATCH_ALERT_SYNC, CloudWatchAlertSync } from './alerts/cloudwatch-alert-sync.js';
import { ScopedExceptionSource } from './alerts/scoped-exception-match.js';
import { AWS_CHECK_INTERVAL_MS, AwsCheck } from './aws/aws-check.js';
import { type AwsConnectionChecker, UnavailableAwsConnectionChecker } from './aws/aws-connection-check.js';
import type { AwsReaderCredentials } from './aws/web-identity.js';
import { WAZUH_CONFIG_INTERVAL_MS, WazuhConfig } from './aws/wazuh-config.js';
import type { WazuhStallProbe } from './aws/wazuh-source-health.js';
import { IocWatch } from './detection-rules/ioc-findings.js';
import { ManagedListSource } from './shared-intel/managed-list.js';
import { caseNoticeSetup, type CaseNoticeSetup } from './cases/case-notice-setup.js';
import { caseTasks } from './cases/case-tasks.js';
import { casesOperable } from './cases/cases-mode.js';
import { CELL_COMMANDS_INTERVAL_MS, CELL_COMMANDS_TASK, CellCommands } from './cell/cell-commands.js';
import { CellReportOutbox } from './cell/cell-report-outbox.js';
import {
  CELL_REPORTS_INTERVAL_MS,
  CELL_REPORTS_TASK,
  CellReportPublisher,
} from './cell/cell-report-publisher.js';
import {
  CELL_TENANT_STATUS_INTERVAL_MS,
  CELL_TENANT_STATUS_TASK,
  CellTenantStatusReporter,
} from './cell/cell-tenant-status.js';
import { CellTenantBootstraps, FileTenantBootstrapSignal } from './cell/tenant-bootstrap-signal.js';
import {
  CELL_USAGE_REPORTS_INTERVAL_MS,
  CELL_USAGE_REPORTS_TASK,
  CellUsageReports,
} from './cell/cell-usage-reports.js';
import { AuditService } from './common/audit/audit.service.js';
import { CloudflareAuditSync } from './cloudflare/cloudflare-audit-sync.js';
import { CloudflareClient } from './cloudflare/cloudflare.client.js';
import {
  announcesCloudflareOauth,
  controlPlaneSyncTask,
} from './control-plane-sync/control-plane-sync-task.js';
import { nodePlan, type WorkerEnv } from './common/config/env.schema.js';
import { loadWorkerConfig } from './common/config/load-config.js';
import { awsSourceFeatures } from './common/config/web-logs.js';
import { loadEnvFileForLocalDevelopment } from './common/config/load-env-file.js';
import { buildPinoOptions } from './common/logger/logger.options.js';
import { PrismaService } from './common/prisma/prisma.service.js';
import {
  CONNECT_ATTEMPTS_PURGE_INTERVAL_MS,
  CONNECT_ATTEMPTS_PURGE_TASK,
  ConnectAttemptsPurge,
} from './cloudflare/oauth/connect-attempts.js';
import {
  CLOUDFLARE_CONNECT_BUDGET_MS,
  CLOUDFLARE_CONNECT_POLL_MS,
  CLOUDFLARE_CONNECT_TASK,
  CloudflareConnectJob,
} from './cloudflare/oauth/connect-job.js';
import { PublicClientTokens } from './cloudflare/oauth/oauth-tokens.js';
import { CREDENTIAL_REKEY_INTERVAL_MS, CredentialRekey } from './credentials/credential-rekey.js';
import { GcpAuditSync } from './gcp/gcp-audit-sync.js';
import {
  MetadataTokenProvider,
  type PubsubReader,
  PubsubRestPublisher,
  PubsubRestReader,
} from './gcp/pubsub.client.js';
import { VaultPubsubReader } from './gcp/vault-pubsub-reader.js';
import { IndexerClient } from './indexer/indexer.client.js';
import { loadIndexerConfig } from './indexer/indexer.config.js';
import { indexerSecretsFor } from './indexer/indexer-secrets.js';
import { mailTransport } from './mail/mail.module.js';
import {
  NODE_STATUS_BUDGET_MS,
  NODE_STATUS_INTERVAL_MS,
  NodeStatusReporter,
} from './node-status/node-status.js';
import {
  NOTIFICATIONS_INTERVAL_MS,
  NOTIFICATIONS_TASK,
  NotificationDispatcher,
} from './notifications/notification-dispatcher.js';
import { UsageNotices } from './notifications/usage-notices.js';
import { TenantPlanResolver } from './plan/tenant-plan.js';
import {
  RETENTION_BUDGET_MS,
  RETENTION_CHECK_INTERVAL_MS,
  RETENTION_TASK,
  RetentionJob,
} from './retention/retention-job.js';
import {
  AWS_VOLUME_BUDGET_MS,
  AWS_VOLUME_TASK,
  AWS_VOLUME_TICK_MS,
  AwsVolumeAudit,
  tenantAwsIdentityFor,
} from './usage/aws-volume.js';
import { WazuhStatsClient } from './usage/wazuh-stats.js';
import { WAZUH_USAGE_INTERVAL_MS, WAZUH_USAGE_TASK, WazuhUsage } from './usage/wazuh-usage.js';
import { type WebLogsTasks, webLogsTasks } from './weblogs/collect/web-logs-tasks.js';
import { type ScheduledTask, Scheduler } from './worker/scheduler.js';

/**
 * Orçamento de uma execução dos syncs de alertas: a validade da concessão no banco, renovada a cada lote. Uma
 * execução mais longa que isso vai para o log como estouro. Os syncs não interrompem no meio: a próxima execução só
 * começa depois que a atual termina, como antes.
 */
const SYNC_BUDGET_MS = 5 * 60 * 1000;

/** A conferência da conexão da AWS e o que roda na partida (a conferência da identidade do nó). */
interface AwsConnectionSetup {
  checker: AwsConnectionChecker;
  /**
   * As sessões no papel de leitura, ou as chaves do cofre na VM própria (null sem a identidade do nó nem o cofre): a
   * conferência e o inventário dividem as mesmas.
   */
  credentials: AwsReaderCredentials | null;
  /**
   * As sessões no papel do bloqueio no WAF (`verax-control-blocker`), com a mesma identidade do nó; null na VM própria
   * (o usuário IAM não assume papel) e sem a identidade do nó.
   */
  blocker: AwsReaderCredentials | null;
  start(): Promise<void>;
}

/**
 * Com o ID da conta de serviço do nó (`NODE_SA_UNIQUE_ID`), a conferência real (PR-V5'): o token do Google pelo
 * metadata, o STS e os buckets. Só então o SDK da AWS é carregado: o nó sem a linha (o da Verax, o ambiente local) não
 * paga a memória dele e responde `check_unavailable`, sem chamar a AWS nem o metadata. Na partida, o `sub` do token
 * do nó é conferido com o ID (sem o token no log); sem `NODE_EGRESS_IPS`, a simulação da permissão demais fica de
 * fora, e o log diz isso.
 *
 * No nó na AWS (`NODE_PLATFORM=aws`), a mesma conferência, com a sessão do `AssumeRole` (o papel da instância, pelo
 * metadata da EC2, e o ExternalId do nó; `aws/assume-role-credentials.ts`); na partida, a credencial da EC2 é conferida
 * com o `AWS_NODE_ROLE_ARN`.
 */
async function awsConnectionSetup(
  config: Readonly<WorkerEnv>,
  prisma: PrismaService,
  logger: Logger,
): Promise<AwsConnectionSetup> {
  if (config.NODE_PLATFORM === 'aws') return assumeRoleSetup(config, logger);
  // VM própria do cliente: sem identidade do Google, a conta é lida com a chave do usuário IAM de leitura que o admin
  // colou no painel, aberta do cofre só aqui. Sem o cofre, nada a conferir.
  if (config.NODE_PLATFORM === 'vm') {
    const keyring = config.credentialsKeyring;
    if (keyring === null) {
      return {
        checker: new UnavailableAwsConnectionChecker(),
        credentials: null,
        blocker: null,
        start: () => Promise.resolve(),
      };
    }
    const [{ VaultKeyCredentials }, { WebIdentityAwsConnectionChecker }] = await Promise.all([
      import('./aws/vault-key-credentials.js'),
      import('./aws/web-identity-checker.js'),
    ]);
    const credentials = new VaultKeyCredentials(prisma, keyring, logger);
    const checker = new WebIdentityAwsConnectionChecker({
      credentials,
      egressIps: config.NODE_EGRESS_IPS ?? [],
      logger,
    });
    return { checker, credentials, blocker: null, start: () => Promise.resolve() };
  }
  const serviceAccountId = config.NODE_SA_UNIQUE_ID;
  if (serviceAccountId === undefined) {
    return {
      checker: new UnavailableAwsConnectionChecker(),
      credentials: null,
      blocker: null,
      start: () => Promise.resolve(),
    };
  }
  const [identity, { WebIdentityAwsConnectionChecker }] = await Promise.all([
    import('./aws/web-identity.js'),
    import('./aws/web-identity-checker.js'),
  ]);
  const audience = config.AWS_WEB_IDENTITY_AUDIENCE ?? AWS_READER_AUDIENCE;
  const idToken = (signal?: AbortSignal) => identity.fetchGoogleIdToken(audience, signal);
  const credentials = new identity.WebIdentityCredentials({ audience, idToken, logger });
  const checker = new WebIdentityAwsConnectionChecker({
    credentials,
    egressIps: config.NODE_EGRESS_IPS ?? [],
    logger,
  });
  return {
    checker,
    credentials,
    // O papel do bloqueio no WAF: só com o recurso ligado no nó (o padrão é desligado).
    blocker: config.WAF_BLOCKING
      ? new identity.WebIdentityCredentials({ audience, idToken, logger, roleArnOf: awsBlockerRoleArn })
      : null,
    start: async () => {
      if (!checker.simulatesPermissions) {
        logger.warn(
          {},
          'sem NODE_EGRESS_IPS no worker: a simulação da permissão demais da AWS fica de fora (o Deny de IP da pilha negaria tudo)',
        );
      }
      identity.reportNodeIdentity(await identity.checkNodeIdentity(serviceAccountId, idToken), logger);
    },
  };
}

/**
 * O nó na AWS: a sessão de cada conta sai do `AssumeRole` com o papel da instância (a cadeia padrão do SDK, que no worker
 * só alcança o metadata da EC2) e o ExternalId do nó, e a conferência é a mesma da GCP. O SDK só é carregado aqui. O
 * ExternalId e o papel da instância são obrigatórios nesta plataforma (a configuração já conferiu).
 */
async function assumeRoleSetup(config: Readonly<WorkerEnv>, logger: Logger): Promise<AwsConnectionSetup> {
  const externalId = config.AWS_READER_EXTERNAL_ID;
  const nodeRoleArn = config.AWS_NODE_ROLE_ARN;
  if (externalId === undefined || nodeRoleArn === undefined) {
    throw new Error('NODE_PLATFORM=aws exige AWS_READER_EXTERNAL_ID e AWS_NODE_ROLE_ARN');
  }
  const [roles, { WebIdentityAwsConnectionChecker }] = await Promise.all([
    import('./aws/assume-role-credentials.js'),
    import('./aws/web-identity-checker.js'),
  ]);
  const credentials = new roles.AssumeRoleCredentials({ externalId, logger });
  const checker = new WebIdentityAwsConnectionChecker({
    credentials,
    egressIps: config.NODE_EGRESS_IPS ?? [],
    logger,
  });
  return {
    checker,
    credentials,
    // O papel do bloqueio no WAF: só com o recurso ligado no nó (o padrão é desligado).
    blocker: config.WAF_BLOCKING
      ? new roles.AssumeRoleCredentials({ externalId, logger, roleArnOf: awsBlockerRoleArn })
      : null,
    start: async () => {
      if (!checker.simulatesPermissions) {
        logger.warn(
          {},
          'sem NODE_EGRESS_IPS no worker: a simulação da permissão demais da AWS fica de fora (o Deny de IP da pilha negaria tudo)',
        );
      }
      roles.reportNodeRole(await roles.checkNodeRole(nodeRoleArn), logger);
    },
  };
}

/**
 * Worker do Verax Control: o mesmo código da API num processo à parte, sem porta aberta. Cada fonte de `SYNC_SOURCES`
 * vira uma tarefa do agendador, a cada `SYNC_INTERVAL_SECONDS`; as tarefas rodam ao mesmo tempo, cada uma no próprio
 * laço. A concessão no banco garante um worker por vez em cada fonte, mesmo com mais de uma réplica. SIGTERM ou SIGINT
 * esperam as execuções em curso terminarem, e elas liberam a concessão.
 *
 * A fonte `wazuh` vira duas tarefas, cada uma com estado e concessão próprios: `wazuh` (os alertas do manager, das
 * contas AWS) e `wazuh-agent-alerts` (os dos agentes nas instâncias do cliente, atribuídos ao cliente do nó só com os
 * agentes ligados; desligados, vão para a fila sem dono). Fora da célula, entra a terceira,
 * `wazuh-cloudwatch-alerts`: os alertas dos grupos do CloudWatch Logs autorizados no onboarding self-service da AWS.
 *
 * A fonte `cloudflare` (auditoria das contas do Cloudflare e, pelo GraphQL, os eventos de segurança das zonas) roda no
 * mesmo intervalo: a auditoria de cada conta a cada `CLOUDFLARE_AUDIT_INTERVAL_SECONDS`, e os eventos em janelas de
 * 15 min, cada uma lida 5 min depois de fechar (o cursor de cada fluxo guarda a próxima leitura). Ela exige o cofre.
 *
 * Com os agentes do Wazuh ligados no nó, entra a tarefa `wazuh-agents`, que grava a lista dos agentes exportada pelo host.
 *
 * Com o cofre de credenciais (as chaves privadas num arquivo do tmpfs do nó, só no nó de cliente), entra também a tarefa diária
 * `credential-rekey`, que recifra com a versão corrente as credenciais (e as concessões do Cloudflare) guardadas com uma
 * versão antiga da chave. A tarefa `cloudflare-oauth-purge`, de hora em hora, vence e apaga as tentativas de conectar o
 * Cloudflare por OAuth. No nó gerenciado, com o cofre, a tarefa `cloudflare-oauth` troca o código de quem conecta, descobre
 * e liga as contas e revoga as autorizações soltas.
 *
 * A tarefa `aws-check` (a cada 30 s) responde o "Verificar" das contas AWS e, sem pedido, confere de novo cada conta já
 * verificada a cada 15 min, com a trilha, o export do GuardDuty e a permissão demais uma vez por dia (PR-V5'). A
 * conferência real só liga com `NODE_SA_UNIQUE_ID` (`awsConnectionSetup`), e com ela entra a tarefa `aws-inventory`
 * (a cada 5 min olha as contas; cada conta já verificada é inventariada uma vez por dia, PR-14', e a postura nativa sai
 * da mesma coleta, PR-15'). Com ela, no nó dedicado, entra também a tarefa `aws-discovery` (onboarding self-service): a
 * cada 30 s executa as descobertas pedidas (pelo "Conectar", pelo painel e uma por dia por conta) e responde as
 * sondagens de permissão das fontes (com `AWS_WEB_LOGS_ENABLED`, também as dos balanceadores).
 * Na célula, a descoberta fica de fora até a coleta da AWS existir lá. Junto com ela
 * entra a tarefa `aws-findings`: a cada 5 min lê, pela API de cada serviço, os achados das fontes autorizadas do
 * GuardDuty, do Security Hub, do Inspector e do Access Analyzer (`aws/findings/`).
 *
 * Com `AWS_WEB_LOGS_ENABLED` (desligada por padrão) e a mesma identidade, fora da célula, entram as dos ataques web pelos logs
 * do ALB (`weblogs/collect/`): `web-logs` (a cada 2 min) lê do S3 os logs dos balanceadores autorizados, e
 * `web-logs-estimate` (a cada 30 s) responde às estimativas de volume pedidas no painel, e `web-logs-alb-logging` (a cada
 * 15 s) liga ou desliga o log de acesso de um ALB, a pedido no painel (só com a pilha com `EnableAlbAccessLogs`).
 *
 * A tarefa `notifications` (a cada 60 s) entrega os avisos por e-mail da fila de saída, com o mesmo transporte da API
 * (`MAIL_TRANSPORT`), e grava os avisos de 80% e 100% do volume mensal do plano. Sem e-mail no nó (`none`), os avisos
 * ficam `skipped`.
 *
 * No nó com o Wazuh (`WAZUH_SIGNAL_DIR`), a tarefa `wazuh-config` (a cada 30 s) avisa o host quando as contas AWS que o
 * manager lê mudam e mostra nas contas o que o host devolve: a aplicação no manager e o token do Google. Com a API do
 * manager (`WAZUH_API_URL`, a CA e a senha do verax_stats), a tarefa `wazuh-usage` (a cada 5 min) mede o volume da AWS
 * pelos contadores do analysisd e acompanha a saúde da ingestão (a Torre e o aviso `aws_ingestion_stalled`). Na célula
 * (CE-09), o analysisd é só o contador do nó (a conferência), e a tarefa `aws-volume` mede o volume da AWS de cada
 * cliente nos buckets dele, com a identidade dele (até o CE-11, sem identidade de cliente, não chama a AWS).
 *
 * No nó de cliente (`NODE_STATUS=true`, do modo cliente do node.conf), entra a tarefa `node-status`, que a cada 5 min
 * publica o estado do nó nos guest attributes da VM para o plano de controle.
 *
 * No nó dedicado de cliente (`CONTROL_PLANE_SYNC=true`, do modo cliente do node.conf, nas duas plataformas), entra a
 * tarefa `control-plane-sync`, que a cada 5 min conta ao plano de controle o que o nó aplicou e traz as fontes de log
 * que a Verax cadastrou no console (`control-plane-sync/`).
 *
 * A tarefa `retention` (PR-19) é o expurgo diário do histórico no banco do nó, pelo prazo do plano de cada cliente
 * (CE-02: no nó dedicado, o `PLAN` e o `PLAN_HISTORY_DAYS`; na célula, o `TenantPlan`): confere a cada 15 min e roda
 * uma vez por dia, depois das 04:00 UTC, por no máximo 10 min.
 *
 * Com `CASES_MODE` em `shadow` ou `on` (o padrão é `off`), entram as tarefas dos casos: `case-assign` (a cada 10 s dá um
 * caso a cada alerta pendente que ainda não tem), `case-watch` (a cada minuto mede o atraso da atribuição, no log) e
 * `case-reconcile` (uma vez por semana confere as contagens dos casos). Só com `on`, `triage-ops` (a cada 5 s executa em
 * lotes as operações de triagem em massa que não cabem na requisição), e o aviso por e-mail dos alertas passa a ser por
 * caso, calculado na própria tarefa `notifications` (`cases/case-notice-setup.ts`).
 *
 * Na célula (`NODE_MODE=cell`, com `CELL_ID`, `CELL_COMMANDS_SUBSCRIPTION` e `CELL_REPORTS_TOPIC`), o canal com o plano
 * de controle (CE-05): `cell-commands` (a cada 10 s) lê os comandos e aplica cada um numa transação, com o relatório na
 * caixa de saída; `cell-reports` (a cada 10 s) publica a caixa de saída no tópico de relatórios; `cell-tenant-status`
 * (a cada 5 min) relata as contas conectadas e o último evento de cada cliente; `cell-usage-reports` (a cada hora)
 * manda o volume de hoje e de ontem de cada cliente (`usage.daily`, CE-09), só quando mudou. O token é o da VM, como o da GCP. A
 * pedido do primeiro administrador de cada cliente novo vai ao host pelas pastas do CE-04 (`TENANT_BOOTSTRAP_DIR` e
 * `TENANT_BOOTSTRAP_STATUS_DIR`), a cada passagem do `cell-commands` até a confirmação. A exportação e o expurgo
 * (CE-16) ainda não estão ligados: os pedidos voltam recusados (`export_unavailable`, `purge_unavailable`), depois das
 * guardas.
 *
 * O pool do banco tem 10 conexões (`PrismaService`): uma por tarefa em curso, com folga para as transações.
 */
async function main(): Promise<void> {
  loadEnvFileForLocalDevelopment();

  let config;
  let tasks: ScheduledTask[];
  let prisma: PrismaService;
  let logger: Logger;
  let aws: AwsConnectionSetup;
  let caseNotices: CaseNoticeSetup;
  let webLogs: WebLogsTasks;
  try {
    const loaded = loadWorkerConfig();
    config = loaded;
    logger = pino(buildPinoOptions(config));
    prisma = new PrismaService(config);
    // O plano de cada cliente (CE-02): no nó dedicado, o do node.conf, que semeia o TenantPlan; na célula, o TenantPlan.
    const plans = new TenantPlanResolver(prisma, config.NODE_MODE, nodePlan(config));
    const intervalMs = config.SYNC_INTERVAL_SECONDS * 1000;
    const agentsTenantId = config.wazuhAgents?.tenantId ?? null;
    // Casos: com CASES_MODE=on, os coletores não avisam alerta por alerta (os avisos são por caso). Nos outros modos, o de
    // sempre.
    caseNotices = caseNoticeSetup(config.CASES_MODE, prisma, logger);
    const { alertNotices } = caseNotices;
    // Exceções amplas (casos, PR-9): só com os casos ligados. Com `off` e `shadow`, nenhum alerta é marcado por elas.
    const scopedExceptions = casesOperable(config.CASES_MODE)
      ? new ScopedExceptionSource(prisma, { logger })
      : undefined;
    // Regras por cliente: o endereço de origem de todo alerta gravado é procurado nas listas de IOCs do cliente (990602) e
    // na lista gerenciada da inteligência compartilhada (990605; sem lista guardada, nada muda).
    const iocs = new IocWatch(prisma, { logger, shared: new ManagedListSource(prisma, { logger }) });
    const ingest = {
      notices: alertNotices,
      iocs,
      ...(scopedExceptions !== undefined && { scopedExceptions }),
    };
    tasks = config.SYNC_SOURCES.flatMap((source): ScheduledTask[] => {
      if (source === 'wazuh') {
        const indexerConfig = loadIndexerConfig();
        const indexer = new IndexerClient(indexerConfig, indexerSecretsFor(indexerConfig));
        // O evento enxuto dos achados de antes do `alertEvent` (sem cópia de log bruto): uma passada por partida, com o
        // cursor na memória da instância.
        const backfill = new AlertEventBackfill(prisma, indexer);
        return [
          {
            name: ALERT_EVENT_BACKFILL,
            intervalMs: ALERT_EVENT_BACKFILL_INTERVAL_MS,
            budgetMs: ALERT_EVENT_BACKFILL_BUDGET_MS,
            run: (signal) => backfill.runOnce(signal),
          },
          {
            name: 'wazuh',
            intervalMs,
            budgetMs: SYNC_BUDGET_MS,
            run: () => new AlertSync(prisma, indexer, ingest).runOnce(),
          },
          {
            name: 'wazuh-agent-alerts',
            intervalMs,
            budgetMs: SYNC_BUDGET_MS,
            run: () => new AgentAlertSync(prisma, indexer, agentsTenantId, ingest).runOnce(),
          },
          // Os alertas dos grupos do CloudWatch Logs que o cliente autorizou (onboarding self-service da AWS). Fora da
          // célula: lá, vários clientes dividem o manager, e o evento não diz de quem é.
          ...(loaded.NODE_MODE === 'cell'
            ? []
            : [
                {
                  name: CLOUDWATCH_ALERT_SYNC,
                  intervalMs,
                  budgetMs: SYNC_BUDGET_MS,
                  run: () => new CloudWatchAlertSync(prisma, indexer, ingest).runOnce(),
                },
              ]),
        ];
      }
      if (source === 'cloudflare') {
        // Auditoria e eventos de segurança do Cloudflare: o token de cada conta vem do cofre do nó, aberto só aqui (a
        // configuração exige as chaves privadas para esta fonte).
        const keyring = loaded.credentialsKeyring;
        if (keyring === null)
          throw new Error('SYNC_SOURCES: a fonte cloudflare exige o cofre de credenciais');
        const cloudflare = new CloudflareAuditSync(prisma, keyring, {
          auditIntervalMs: loaded.CLOUDFLARE_AUDIT_INTERVAL_SECONDS * 1000,
          logger,
          ...ingest,
        });
        return [
          {
            name: 'cloudflare',
            intervalMs,
            budgetMs: SYNC_BUDGET_MS,
            run: (signal) => cloudflare.runOnce(new Date(), signal),
          },
        ];
      }
      // Auditoria da GCP: o token vem da identidade da VM do nó, sem chave. Fora da GCP (a VM própria do cliente e o nó
      // na AWS), da chave da conta de serviço de leitura de cada conta, aberta do cofre só aqui (a configuração exige as
      // chaves privadas).
      let reader: PubsubReader;
      if (loaded.NODE_PLATFORM !== 'gcp') {
        const keyring = loaded.credentialsKeyring;
        if (keyring === null)
          throw new Error('SYNC_SOURCES: a fonte gcp fora da GCP exige o cofre de credenciais');
        reader = new VaultPubsubReader(prisma, keyring);
      } else {
        reader = new PubsubRestReader(new MetadataTokenProvider());
      }
      const sync = new GcpAuditSync(prisma, reader, ingest);
      return [{ name: 'gcp', intervalMs, budgetMs: SYNC_BUDGET_MS, run: () => sync.runOnce() }];
    });
    // Agentes do Wazuh nas instâncias do cliente (WAZUH_AGENTS=true no node.conf): a lista que o host exporta do
    // manager, no mesmo intervalo das fontes.
    if (config.wazuhAgents !== null) {
      const agents = new WazuhAgentsSync(prisma, config.wazuhAgents);
      tasks.push({ name: 'wazuh-agents', intervalMs, budgetMs: SYNC_BUDGET_MS, run: () => agents.runOnce() });
    }
    // Conexão da AWS: a API só grava o pedido do "Verificar"; o worker, o único contêiner com o metadata, responde e,
    // sem pedido, confere de novo as contas já verificadas.
    aws = await awsConnectionSetup(loaded, prisma, logger);
    // Onboarding self-service: as tags do papel e a descoberta das fontes só no nó dedicado. Na célula compartilhada, a
    // coleta da AWS ainda não foi construída (CE-11/CE-12), e a conferência segue como antes.
    const awsOnboarding = config.NODE_MODE !== 'cell';
    const awsCheck = new AwsCheck(prisma, aws.checker, { onboarding: awsOnboarding });
    tasks.push({
      name: 'aws-check',
      intervalMs: AWS_CHECK_INTERVAL_MS,
      budgetMs: SYNC_BUDGET_MS,
      run: async (signal) => ({
        requests: await awsCheck.runOnce(signal),
        periodic: await awsCheck.recheck(signal),
      }),
    });
    // Avisos por e-mail: o transporte da mesma fábrica da API. A configuração já exigiu o remetente e a origem do painel
    // com o e-mail ligado.
    const mailer =
      config.MAIL_TRANSPORT === 'none'
        ? null
        : { transport: mailTransport(config), webOrigin: config.WEB_ORIGIN as string };
    const notifications = new NotificationDispatcher(prisma, mailer, {
      usage: new UsageNotices(prisma, plans),
      ...caseNotices.dispatcher,
    });
    tasks.push({
      name: NOTIFICATIONS_TASK,
      intervalMs: NOTIFICATIONS_INTERVAL_MS,
      budgetMs: SYNC_BUDGET_MS,
      run: (signal) => notifications.runOnce(signal),
    });
    // Inventário e postura da AWS (Ativos e Postura): só com a identidade do nó, pela mesma sessão da conferência. Os
    // clientes do IAM, do EC2, do S3, do S3 Control, do CloudTrail e do GuardDuty só são carregados aqui.
    if (aws.credentials !== null) {
      const inventory = await import('./inventory/inventory-job.js');
      const { sdkInventoryClients } = await import('./inventory/inventory.js');
      const sync = new inventory.AwsInventorySync(prisma, aws.credentials, sdkInventoryClients);
      tasks.push({
        name: 'aws-inventory',
        intervalMs: inventory.AWS_INVENTORY_TICK_MS,
        budgetMs: inventory.AWS_INVENTORY_BUDGET_MS,
        run: (signal) => sync.runOnce(signal),
      });
      // Bloqueios do WAF (só leitura): as Web ACLs, os IP sets e as regras de JA4/JA3 de cada conta, pela mesma sessão e
      // pelos clientes da descoberta (a trava de só leitura em toda chamada).
      const wafBlocks = await import('./waf-blocks/waf-blocks-job.js');
      const { sdkDiscoveryClients: wafClients } = await import('./aws/discovery/sdk-clients.js');
      const waf = new wafBlocks.WafBlocksSync(prisma, aws.credentials, wafClients);
      tasks.push({
        name: wafBlocks.WAF_BLOCKS_SYNC,
        intervalMs: wafBlocks.WAF_BLOCKS_TICK_MS,
        budgetMs: wafBlocks.WAF_BLOCKS_BUDGET_MS,
        run: (signal) => waf.runOnce(signal),
      });
      // Descoberta das fontes de log (onboarding self-service): pela mesma sessão, só com chamadas de leitura. Os
      // clientes dos serviços que ela lê (CloudWatch Logs, WAF, Security Hub, Inspector...) só são carregados aqui.
      if (awsOnboarding) {
        const discovery = await import('./aws/discovery/discovery-job.js');
        const { sdkDiscoveryClients } = await import('./aws/discovery/sdk-clients.js');
        const discover = new discovery.AwsDiscovery(prisma, aws.credentials, sdkDiscoveryClients, {
          features: awsSourceFeatures(loaded),
        });
        tasks.push({
          name: 'aws-discovery',
          intervalMs: discovery.AWS_DISCOVERY_TICK_MS,
          budgetMs: discovery.AWS_DISCOVERY_BUDGET_MS,
          run: (signal) => discover.runOnce(signal),
        });
        // Achados das fontes autorizadas lidas por API (GuardDuty, Security Hub, Inspector e Access Analyzer): a mesma
        // sessão e os mesmos clientes com a trava de só leitura. Fora da célula, como a descoberta.
        const findings = await import('./aws/findings/findings-job.js');
        const collect = new findings.AwsFindings(prisma, aws.credentials, sdkDiscoveryClients, {
          ...ingest,
        });
        // Bloqueio de IP no WAF com aprovação: a única escrita da Verax no WAF do cliente, só nas listas da Verax (pilha
        // verax-control-blocker), pelo papel do bloqueio. Só com WAF_BLOCKING=true no node.conf (o padrão é desligado).
        if (aws.blocker !== null) {
          const wafBlock = await import('./waf-blocks/waf-block-job.js');
          const block = new wafBlock.WafBlockSync(
            prisma,
            aws.blocker,
            wafBlock.sdkBlockerClients,
            new AuditService(),
            {
              maxEntries: loaded.WAF_BLOCK_MAX_ENTRIES,
            },
          );
          tasks.push({
            name: wafBlock.WAF_BLOCK_SYNC,
            intervalMs: wafBlock.WAF_BLOCK_TICK_MS,
            budgetMs: wafBlock.WAF_BLOCK_BUDGET_MS,
            run: (signal) => block.runOnce(signal),
          });
        }
        tasks.push({
          name: findings.AWS_FINDINGS_SYNC,
          intervalMs: findings.AWS_FINDINGS_TICK_MS,
          budgetMs: findings.AWS_FINDINGS_BUDGET_MS,
          run: (signal) => collect.runOnce(signal),
        });
        // O log do WAF no CloudWatch Logs, de passagem: consultas agregadas do CloudWatch Logs Insights na conta do
        // cliente, pela mesma sessão, com a trava que só deixa passar as chamadas das consultas. Nenhuma linha do log sai
        // de lá, e o Wazuh nunca lê esses grupos. Fora da célula, como a descoberta.
        const wafInsights = await import('./waf-insights/waf-insights-job.js');
        const insights = new wafInsights.WafInsights(prisma, aws.credentials, sdkDiscoveryClients, {
          ...ingest,
        });
        tasks.push({
          name: wafInsights.WAF_INSIGHTS_SYNC,
          intervalMs: wafInsights.WAF_INSIGHTS_TICK_MS,
          budgetMs: wafInsights.WAF_INSIGHTS_BUDGET_MS,
          run: (signal) => insights.runOnce(signal),
        });
      }
    }

    // Ataques web pelos logs do ALB: só com a linha ligada. Desligada, nada é carregado.
    webLogs = await webLogsTasks(loaded, {
      prisma,
      credentials: aws.credentials,
      ...ingest,
      logger,
    });
    tasks.push(...webLogs.tasks);

    // Wazuh do nó (perfil standard): a geração das contas AWS para o host aplicar no manager, e o estado da coleta que o
    // host devolve, pela pasta dos sinais (sem segredo; quem escreve a configuração do manager é só o gerador).
    if (config.WAZUH_SIGNAL_DIR !== undefined) {
      // Onboarding self-service (só no nó dedicado): a tarefa também grava a saúde de cada fonte lida pelo Wazuh, pelo
      // sinal `progress` do host. Com a sessão de leitura das contas, confere na origem a fonte contínua que parou de
      // andar (uma listagem do bucket, só leitura); sem ela, nenhuma fonte é marcada como parada.
      let stallProbe: WazuhStallProbe | null = null;
      if (awsOnboarding && aws.credentials !== null) {
        const [{ S3StallProbe }, { sdkDiscoveryClients }] = await Promise.all([
          import('./aws/wazuh-stall-probe.js'),
          import('./aws/discovery/sdk-clients.js'),
        ]);
        stallProbe = new S3StallProbe(aws.credentials, sdkDiscoveryClients);
      }
      const wazuhConfig = new WazuhConfig(prisma, config.WAZUH_SIGNAL_DIR, {
        sourceHealth: awsOnboarding,
        stallProbe,
        logger,
      });
      tasks.push({
        name: 'wazuh-config',
        intervalMs: WAZUH_CONFIG_INTERVAL_MS,
        budgetMs: SYNC_BUDGET_MS,
        run: (signal) => wazuhConfig.runOnce(signal),
      });
    }
    // Medidor da AWS e saúde da ingestão (perfil standard, PR-V6): os contadores do analysisd pela API do manager, com o
    // usuário verax_stats (só manager:read) e o TLS conferido com a CA do nó.
    if (config.wazuhApi !== null) {
      const stats = new WazuhStatsClient({
        url: config.wazuhApi.url,
        caFile: config.wazuhApi.caFile,
        password: config.wazuhApi.password(),
      });
      const usage = new WazuhUsage(prisma, stats, {
        // Na célula (CE-09), o analysisd é só o contador do nó: o volume de cada cliente vem da medição na origem.
        mode: config.NODE_MODE,
        logger,
        agentsTenantId: config.wazuhAgents?.tenantId ?? null,
      });
      tasks.push({
        name: WAZUH_USAGE_TASK,
        intervalMs: WAZUH_USAGE_INTERVAL_MS,
        budgetMs: SYNC_BUDGET_MS,
        run: (signal) => usage.runOnce(signal),
      });
    }

    // Medição do volume da AWS na origem (CE-09), só na célula: cada cliente com a própria identidade. Até o CE-11, a
    // célula não tem identidade de cliente nenhum, e a tarefa não chama a AWS (conta as contas em identityUnavailable).
    // O cliente do S3 só é carregado aqui.
    if (config.NODE_MODE === 'cell') {
      const { sdkVolumeS3 } = await import('./usage/aws-volume-sdk.js');
      const volume = new AwsVolumeAudit(
        prisma,
        tenantAwsIdentityFor(config.NODE_MODE, aws.credentials),
        sdkVolumeS3,
        { logger },
      );
      tasks.push({
        name: AWS_VOLUME_TASK,
        intervalMs: AWS_VOLUME_TICK_MS,
        budgetMs: AWS_VOLUME_BUDGET_MS,
        run: (signal) => volume.runOnce(signal),
      });
    }

    // Expurgo diário do histórico (só o banco do nó; o índice do Wazuh tem a retenção própria).
    const retention = new RetentionJob(prisma, { plans });
    tasks.push({
      name: RETENTION_TASK,
      intervalMs: RETENTION_CHECK_INTERVAL_MS,
      budgetMs: RETENTION_BUDGET_MS,
      run: (signal) => retention.maybeRun(new Date(), signal),
    });
    // Faxina das tentativas de conectar o Cloudflare por OAuth (só o banco do nó).
    const connectsCloudflare = config.controlPlaneSync !== null && announcesCloudflareOauth(config);
    const connectAttempts = new ConnectAttemptsPurge(prisma, undefined, connectsCloudflare);
    tasks.push({
      name: CONNECT_ATTEMPTS_PURGE_TASK,
      intervalMs: CONNECT_ATTEMPTS_PURGE_INTERVAL_MS,
      budgetMs: SYNC_BUDGET_MS,
      run: (signal) => connectAttempts.runOnce(new Date(), signal),
    });
    // Casos (agrupamento dos alertas): com CASES_MODE=off, o padrão, nenhuma tarefa.
    tasks.push(...caseTasks(config.CASES_MODE, prisma, logger));
    const keyring = config.credentialsKeyring;
    if (keyring !== null) {
      const rekey = new CredentialRekey(prisma, keyring);
      tasks.push({
        name: 'credential-rekey',
        intervalMs: CREDENTIAL_REKEY_INTERVAL_MS,
        budgetMs: SYNC_BUDGET_MS,
        run: (signal) => rekey.runOnce(signal),
      });
    }
    // Conexão do Cloudflare por OAuth (CF-4), só no nó gerenciado: a troca do código, a descoberta, a ligação das contas e a
    // revogação. Roda mesmo com o OAuth desligado: as autorizações soltas ainda são revogadas. Sem o coletor do Cloudflare
    // (ou sem a sincronização), nenhuma conta nova é ligada.
    if (keyring !== null && config.NODE_MODE === 'dedicated' && config.NODE_PLATFORM === 'gcp') {
      const connect = new CloudflareConnectJob(prisma, keyring, plans, {
        oauth: new PublicClientTokens(),
        // As provas são uma leitura pequena por conta: sem novas tentativas dentro da chamada, e com prazo curto.
        client: new CloudflareClient({ timeoutMs: 10_000, retryDelaysMs: [] }),
        connect: connectsCloudflare,
        logger,
      });
      tasks.push({
        name: CLOUDFLARE_CONNECT_TASK,
        intervalMs: CLOUDFLARE_CONNECT_POLL_MS,
        budgetMs: CLOUDFLARE_CONNECT_BUDGET_MS,
        run: (signal) => connect.watch(signal),
      });
    }
    // Canal da célula com o plano de controle (CE-05): os comandos, a caixa de saída dos relatórios e o estado de cada
    // cliente. O token é o da VM, que só lê a assinatura de comandos e só publica no tópico de relatórios desta célula.
    if (config.cellChannel !== null) {
      const channel = config.cellChannel;
      const tokens = new MetadataTokenProvider();
      const outbox = new CellReportOutbox(channel.cellId);
      const commands = new CellCommands(prisma, {
        cellId: channel.cellId,
        subscription: channel.commandsSubscription,
        reader: new PubsubRestReader(tokens),
        outbox,
        logger,
        // O pedido do primeiro administrador ao host (CE-04), repetido a cada passagem até a confirmação. Sem as pastas,
        // os pedidos ficam no banco esperando.
        bootstraps: new CellTenantBootstraps(
          prisma,
          config.tenantBootstrap === null
            ? null
            : new FileTenantBootstrapSignal(
                config.tenantBootstrap.requestsDir,
                config.tenantBootstrap.statusDir,
              ),
        ),
      });
      const publisher = new CellReportPublisher(
        prisma,
        new PubsubRestPublisher(tokens),
        channel.reportsTopic,
        logger,
      );
      const tenantStatus = new CellTenantStatusReporter(prisma, outbox);
      const usageReports = new CellUsageReports(prisma, outbox);
      tasks.push(
        {
          name: CELL_COMMANDS_TASK,
          intervalMs: CELL_COMMANDS_INTERVAL_MS,
          budgetMs: SYNC_BUDGET_MS,
          run: (signal) => commands.runOnce(signal),
        },
        {
          name: CELL_REPORTS_TASK,
          intervalMs: CELL_REPORTS_INTERVAL_MS,
          budgetMs: SYNC_BUDGET_MS,
          run: (signal) => publisher.runOnce(signal),
        },
        {
          name: CELL_TENANT_STATUS_TASK,
          intervalMs: CELL_TENANT_STATUS_INTERVAL_MS,
          budgetMs: SYNC_BUDGET_MS,
          run: (signal) => tenantStatus.runOnce(signal),
        },
        {
          name: CELL_USAGE_REPORTS_TASK,
          intervalMs: CELL_USAGE_REPORTS_INTERVAL_MS,
          budgetMs: SYNC_BUDGET_MS,
          run: (signal) => usageReports.runOnce(signal),
        },
      );
    }
    // Estado do nó nos guest attributes (nó de cliente): o worker é o único contêiner que alcança o servidor de
    // metadados.
    if (config.nodeStatus !== null) {
      const reporter = new NodeStatusReporter(prisma, { version: config.nodeStatus.version, logger });
      tasks.push({
        name: 'node-status',
        intervalMs: NODE_STATUS_INTERVAL_MS,
        budgetMs: NODE_STATUS_BUDGET_MS,
        run: (signal) => reporter.runOnce(signal),
      });
    }
    // Sincronização com o plano de controle (nó dedicado de cliente): as fontes de log do console. Na GCP, o worker é o
    // único contêiner que alcança o metadata (o token do nó); na VM própria, a chave do nó vem do tmpfs.
    const controlPlane = await controlPlaneSyncTask(config, { prisma, plans, logger });
    if (controlPlane !== null) tasks.push(controlPlane);
  } catch (error) {
    // Só nomes de variáveis e o problema; nenhum valor é impresso.
    console.error((error as Error).message);
    process.exit(1);
  }

  const scheduler = new Scheduler(tasks, logger);
  const stopRequested = new Promise<void>((resolve) => {
    process.once('SIGTERM', () => resolve());
    process.once('SIGINT', () => resolve());
  });

  logger.info(
    {
      intervalSeconds: config.SYNC_INTERVAL_SECONDS,
      tasks: tasks.map((task) => task.name),
      nodeMode: config.NODE_MODE,
      // Só o id da célula (null fora dela ou sem o canal), nunca a assinatura nem o tópico.
      cellId: config.cellChannel?.cellId ?? null,
      // Na célula, o plano é de cada cliente: o do ambiente não vale.
      plan: config.NODE_MODE === 'cell' ? null : config.PLAN,
      // Só o tipo do transporte dos avisos, nunca o servidor, o usuário ou o remetente.
      mailTransport: config.MAIL_TRANSPORT,
      // Só a versão corrente da chave do cofre (null sem o cofre), nunca a chave.
      vaultKeyVersion: config.credentialsKeyring?.current ?? null,
      // Só a origem do plano de controle (null com a sincronização desligada), nunca a chave do nó.
      controlPlaneOrigin: config.controlPlaneSync?.origin ?? null,
      ...(config.CASES_MODE !== 'off' && { casesMode: config.CASES_MODE }),
    },
    'worker iniciado',
  );
  if (config.cellChannel !== null && config.tenantBootstrap === null) {
    logger.warn(
      {},
      'célula sem TENANT_BOOTSTRAP_DIR e TENANT_BOOTSTRAP_STATUS_DIR: o primeiro administrador dos clientes novos fica esperando',
    );
  }
  if (config.NODE_MODE === 'cell' && config.cellChannel === null) {
    logger.warn(
      {},
      'célula sem CELL_ID, CELL_COMMANDS_SUBSCRIPTION e CELL_REPORTS_TOPIC: o canal com o plano de controle fica desligado',
    );
  }
  await aws.start();
  await caseNotices.start();
  scheduler.start();
  await stopRequested;
  await scheduler.stop();
  await caseNotices.finish();
  await webLogs.close();
  await prisma.$disconnect();
  logger.info('worker encerrado');
}

void main();
