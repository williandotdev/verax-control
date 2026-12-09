-- A 990406 (falhas de login seguidas de sucesso) passa a pedir um sinal do log do WAF (decisão do responsável, 09/12/2026):
-- com o log do WAF lido pela Verax, ela só vira alerta se os logins do endereço vieram sem o cabeçalho de identificação do
-- visitante (o nome é de cada cliente) ou com impressão TLS (JA4) de ferramenta. Sem como conferir, alerta como antes.
--
-- 1. `DetectionTuning.visitorHeader`: o nome do cabeçalho, parâmetro do caso de uso `SC-0002`. Null: sinal desligado.
-- 2. `WebLoginCheck`: a 990406 à espera do log do WAF (o achado pronto, só até a conferência) e, depois, só a decisão e as
--    notas que ela pôs no alerta, por 24 h, para a reavaliação do motor não conferir de novo. Nenhuma linha de log.
--
-- Só acrescenta: uma coluna nula e uma tabela nova, com os índices, as chaves estrangeiras e os CHECKs delas. A imagem
-- anterior do nó continua funcionando neste esquema (a volta de versão não desfaz migrations): ela não lê a coluna nem a
-- tabela, e as chaves estrangeiras são em cascata. O que estiver à espera numa volta de versão não é conferido nem vira
-- alerta (até uns 35 minutos de 990406), e sai com o expurgo da versão nova, ou com o cliente.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo. As migrations rodam com a API
-- e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- AlterTable
ALTER TABLE "DetectionTuning" ADD COLUMN     "visitorHeader" VARCHAR(64);

-- CreateTable
CREATE TABLE "WebLoginCheck" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "sourceId" UUID NOT NULL,
    "findingKey" VARCHAR(128) NOT NULL,
    "state" VARCHAR(16) NOT NULL,
    "draft" JSONB,
    "notes" VARCHAR(32)[] DEFAULT ARRAY[]::VARCHAR(32)[],
    "checkFrom" TIMESTAMPTZ(3) NOT NULL,
    "checkTo" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "readyAt" TIMESTAMPTZ(3) NOT NULL,
    "deadlineAt" TIMESTAMPTZ(3) NOT NULL,
    "expiresAt" TIMESTAMPTZ(3) NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "WebLoginCheck_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "WebLoginCheck_state_readyAt_idx" ON "WebLoginCheck"("state", "readyAt");

-- CreateIndex
CREATE INDEX "WebLoginCheck_expiresAt_idx" ON "WebLoginCheck"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "WebLoginCheck_tenantId_findingKey_key" ON "WebLoginCheck"("tenantId", "findingKey");

-- AddForeignKey
ALTER TABLE "WebLoginCheck" ADD CONSTRAINT "WebLoginCheck_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WebLoginCheck" ADD CONSTRAINT "WebLoginCheck_sourceId_tenantId_fkey" FOREIGN KEY ("sourceId", "tenantId") REFERENCES "AwsSource"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- O nome do cabeçalho entra no texto da consulta do log do WAF (a exceção documentada em `waf-insights/queries.ts`): só a
-- forma do cabeçalho HTTP em minúsculas, a mesma que a API e a montagem da consulta conferem.
ALTER TABLE "DetectionTuning" ADD CONSTRAINT "DetectionTuning_visitor_header_check" CHECK (
  "visitorHeader" IS NULL OR "visitorHeader" ~ '^[a-z0-9-]{1,64}$'
);

-- O achado só existe enquanto espera (até 32 KB: a evidência tem teto de 16 KB); as notas, só no que virou alerta, e só as
-- da conferência; a chave é a do achado do balanceador; o período e os prazos estão em ordem.
ALTER TABLE "WebLoginCheck" ADD CONSTRAINT "WebLoginCheck_values_check" CHECK (
  "state" IN ('pending', 'alerted', 'dropped')
  AND ("state" = 'pending') = ("draft" IS NOT NULL)
  AND "notes" IS NOT NULL
  AND "notes" <@ ARRAY['waf_no_visitor_header', 'waf_tool_ja4', 'waf_unchecked']::VARCHAR(32)[]
  AND ("state" = 'alerted' OR cardinality("notes") = 0)
  AND ("draft" IS NULL OR (jsonb_typeof("draft") = 'object' AND octet_length("draft"::text) <= 32768))
  AND "findingKey" ~ '^aws/[0-9]{12}/alb:[0-9a-f]{40}$'
  AND "checkFrom" <= "checkTo"
  AND "readyAt" <= "deadlineAt"
);

COMMIT;
