-- Modelo 4 do papel de leitura (verax-control-reader): a capacidade e a autorização `runtime`, a saúde da operação (o
-- parâmetro ReadRuntimeHealth do template, `AWS_READER_CAPABILITIES` e `AWS_READER_AUTHORIZATIONS`). As duas travas da
-- conta passam a aceitá-la: as capacidades lidas das tags do papel e a escolha do cliente no "Conectar com AWS", com
-- `runtime` no fim da ordem do catálogo. O Postgres não altera um CHECK: cada um sai e volta igual, com o valor a mais,
-- na mesma transação. Nenhuma linha muda, e toda linha que valia continua valendo (as listas só crescem); a imagem
-- anterior do nó lê `runtime` e o ignora (`accountCapabilities` e `parseChosenCapabilities` filtram pelo catálogo).

-- AlterTable
ALTER TABLE "CloudAccount" DROP CONSTRAINT "CloudAccount_aws_onboarding_check";
ALTER TABLE "CloudAccount" ADD CONSTRAINT "CloudAccount_aws_onboarding_check" CHECK (
  (
    "provider" = 'aws'
    OR (
      "awsConnectRequestedAt" IS NULL
      AND "awsTemplateVersion" IS NULL
      AND "awsCapabilitiesCheckedAt" IS NULL
      AND cardinality("awsCapabilities") = 0
      AND cardinality("awsDiscoveredRegions") = 0
    )
  )
  AND ("awsTemplateVersion" IS NULL OR "awsTemplateVersion" >= 1)
  AND "awsCapabilities" <@ ARRAY['discovery', 'service-logs', 'findings', 'log-groups', 'runtime']::text[]
);

-- AlterTable
ALTER TABLE "CloudAccount" DROP CONSTRAINT "CloudAccount_aws_chosen_capabilities_check";
ALTER TABLE "CloudAccount" ADD CONSTRAINT "CloudAccount_aws_chosen_capabilities_check" CHECK (
  "awsChosenCapabilities" IS NULL
  OR (
    "provider" = 'aws'
    AND "awsChosenCapabilities" ~ '^((service-logs)( findings)?( log-groups)?( runtime)?|(findings)( log-groups)?( runtime)?|(log-groups)( runtime)?|(runtime))?$'
  )
);
