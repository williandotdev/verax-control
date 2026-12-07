-- Leitura da conta AWS inteira (decisão do responsável de 04/12/2026): do grupo do CloudWatch Logs, só o de peso
-- `standard` (CloudTrail, bancos e EKS) continua no módulo `aws-cloudwatchlogs` do Wazuh do nó. O pesado (o log do WAF,
-- os VPC Flow Logs, o API Gateway, o Route 53 e os logs de aplicação: ECS, Lambda, Amplify e os de nome próprio) e o
-- ruído (métricas e saída de build) passam ao leitor de passagem do worker (`awsSourceCollector` em `packages/shared`).
--
-- O grupo desses que já estava autorizado e na lista do manager sai dela na versão nova, e a saúde que a tarefa
-- `wazuh-config` gravou nele (configurando, sem eventos, coletando, parado ou o erro da coleta) deixaria de ser
-- verdade: ninguém mais a atualiza. Uma vez, aqui, ele volta a esperar o coletor (`authorized`, `awaiting_collector`),
-- sem a última confirmação nem o atraso; a autorização (quem, quando, a partir de quando) não muda. Cada fonte tocada
-- deixa um registro de sistema na trilha do cliente, como a mudança de estado que a tarefa grava. Sem mudança de schema.

WITH previous AS (
  SELECT s."id", s."tenantId", s."cloudAccountId", s."kind", s."region", s."state", s."stateCode"
    FROM "AwsSource" s
   WHERE s."kind" = 'cloudwatch_log_group'
     AND s."origin" = 'discovered'
     AND s."authorizedAt" IS NOT NULL
     AND s."revokedAt" IS NULL
     AND s."state" IN ('configuring', 'waiting_events', 'collecting', 'stalled', 'ingestion_error')
     AND s."details" ->> 'category' IN (
       'vpc_flow_logs', 'waf', 'api_gateway', 'route53', 'lambda', 'amplify', 'containers', 'other',
       'metrics', 'codebuild'
     )
     FOR UPDATE
),
handed AS (
  UPDATE "AwsSource" s
     SET "state" = 'authorized',
         "stateCode" = 'awaiting_collector',
         "stateSince" = now(),
         "lastSyncAt" = NULL,
         "lagSeconds" = NULL
    FROM previous p
   WHERE s."id" = p."id"
  RETURNING p."id", p."tenantId", p."cloudAccountId", p."kind", p."region", p."state", p."stateCode"
)
INSERT INTO "AuditLog" ("id", "actorType", "tenantId", "action", "resourceType", "resourceId", "outcome", "before", "after")
SELECT
  uuidv7(),
  'system',
  h."tenantId"::text,
  'cloud_account.aws_source_collection',
  'cloud_account',
  h."cloudAccountId"::text,
  'success',
  jsonb_build_object(
    'sourceId', h."id", 'kind', h."kind", 'region', h."region",
    'state', h."state", 'stateCode', h."stateCode"
  ),
  jsonb_build_object(
    'sourceId', h."id", 'kind', h."kind", 'region', h."region",
    'state', 'authorized', 'stateCode', 'awaiting_collector', 'reason', 'passthrough_reader'
  )
FROM handed h;
