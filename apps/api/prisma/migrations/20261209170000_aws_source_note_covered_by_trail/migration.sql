-- A nota `covered_by_trail` das fontes (leitura da conta inteira, decisão de 04/12/2026): o grupo do CloudWatch Logs que
-- recebe a cópia de uma trilha cujo bucket o Verax já lê. São os mesmos eventos da trilha (e o dobro do volume), e a cópia
-- do bucket chega com as regras do CloudTrail: o grupo fica fora da leitura por padrão, e o painel diz o motivo. A lista
-- de notas do CHECK da descoberta ganha esse valor: o Postgres não altera um CHECK, então a constraint sai e volta igual,
-- com a nota a mais, na mesma transação.
--
-- Nenhuma linha muda, e toda linha que valia continua valendo (a lista só cresce). A imagem anterior do nó continua
-- funcionando neste esquema: ela não conhece a nota, a resposta da API dela deixa de fora a que não conhece, e a
-- descoberta dela regrava as notas que conhece.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo.
BEGIN;

-- AlterTable
ALTER TABLE "AwsSource" DROP CONSTRAINT "AwsSource_discovery_check";
ALTER TABLE "AwsSource" ADD CONSTRAINT "AwsSource_discovery_check" CHECK (
  "availability" IN ('available', 'not_enabled', 'no_destination', 'unsupported_destination', 'unsupported_format')
  AND ("loggingState" IS NULL OR "loggingState" IN ('logging', 'stopped', 'enabled', 'disabled', 'publishing'))
  AND "permission" IN ('granted', 'missing', 'unknown')
  AND ("permissionDetail" IS NULL OR "permissionDetail" ~ '^[A-Za-z0-9_:-]{1,96}$')
  AND jsonb_typeof("details") = 'object'
  AND "notes" <@ ARRAY[
    'aws_cost_guardduty', 'aws_cost_security_hub', 'aws_cost_inspector', 'aws_cost_access_analyzer',
    'aws_cost_new_trail', 'aws_cost_flow_logs', 'aws_cost_waf_logging', 'high_volume', 'tag_required',
    'stack_update_required', 'additional_bucket_required', 'central_bucket', 'covered_by_api', 'covered_by_legacy',
    'recommended', 'not_security_events', 'not_collected_yet', 'flow_logs_read_together', 'aws_cost_alb_logs',
    'covered_by_trail'
  ]::text[]
);

COMMIT;
