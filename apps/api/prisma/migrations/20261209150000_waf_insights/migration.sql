-- O log do WAF lido de passagem (04/12/2026): o grupo `aws-waf-logs-*` do CloudWatch Logs que o cliente autoriza é lido pelo
-- worker com consultas agregadas do CloudWatch Logs Insights, na conta do cliente, e nenhuma linha do log sai de lá.
--
-- - `AnalyzedUsageDay`: o que as consultas varreram, por fonte e dia (bytes, eventos, consultas, janelas). É o volume
--   "analisado", à parte do plano: nada disso entra no `IngestUsage` nem no `IngestUsageDay`.
-- - O tipo `waf_ja4` da linha de base (`TenantBaselineTrack`): as impressões JA4 já vistas no log do WAF de cada cliente,
--   guardadas só como resumo SHA-256 cortado (32 hexadecimais, com o cliente e o tipo no que é resumido).
--
-- Só acrescenta: uma tabela nova e um valor a mais no CHECK dos tipos. A imagem anterior do nó continua funcionando neste
-- esquema (a volta de versão não desfaz migrations):
--   - nenhuma coluna ou enum que ela usa muda, e o CHECK dos tipos só aceita mais;
--   - as chaves estrangeiras novas são em cascata: ela apaga o cliente e a fonte sem conhecer a tabela nova;
--   - ela não grava na tabela nova nem no tipo novo; o expurgo da linha de base dela limpa o tipo novo como os outros.
--
-- A chave composta da fonte leva o cliente e não se propaga na troca dele (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- CreateTable
CREATE TABLE "AnalyzedUsageDay" (
    "tenantId" UUID NOT NULL,
    "sourceId" UUID NOT NULL,
    "day" DATE NOT NULL,
    "bytesScanned" BIGINT NOT NULL,
    "records" BIGINT NOT NULL,
    "queries" INTEGER NOT NULL,
    "windows" INTEGER NOT NULL,
    "skipped" INTEGER NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "AnalyzedUsageDay_pkey" PRIMARY KEY ("tenantId","sourceId","day")
);

-- CreateIndex
CREATE INDEX "AnalyzedUsageDay_tenantId_day_idx" ON "AnalyzedUsageDay"("tenantId", "day");

-- AddForeignKey
ALTER TABLE "AnalyzedUsageDay" ADD CONSTRAINT "AnalyzedUsageDay_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AnalyzedUsageDay" ADD CONSTRAINT "AnalyzedUsageDay_sourceId_tenantId_fkey" FOREIGN KEY ("sourceId", "tenantId") REFERENCES "AwsSource"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- Só contagens, nunca negativas.
ALTER TABLE "AnalyzedUsageDay" ADD CONSTRAINT "AnalyzedUsageDay_counts_check" CHECK (
  "bytesScanned" >= 0 AND "records" >= 0 AND "queries" >= 0 AND "windows" >= 0 AND "skipped" >= 0
);

-- Os tipos de `BASELINE_KINDS` (`src/baseline/baseline-kinds.ts`), com o `waf_ja4`.
ALTER TABLE "TenantBaselineTrack" DROP CONSTRAINT "TenantBaselineTrack_kind_check";
ALTER TABLE "TenantBaselineTrack" ADD CONSTRAINT "TenantBaselineTrack_kind_check" CHECK (
  "kind" IN ('login_country', 'login_asn', 'external_actor', 'login_agent', 'waf_ja4')
);

COMMIT;
