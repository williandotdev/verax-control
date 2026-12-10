-- A tela Bloqueios mostra o motivo de cada IP bloqueado (10/12/2026). Uma das partes vem do log do WAF que a Verax já lê:
-- quantas requisições do endereço o WAF barrou, e por qual regra. A tarefa `waf-insights` passa a contar, numa terceira
-- consulta agregada da janela (só quando a conta e a região têm IP nas listas de bloqueio), as barradas por IP e regra, e
-- grava só a contagem dos valores das listas. Nenhuma linha de log.
--
-- 1. `WafBlockedCount`: por fonte, dia, valor da lista e regra, as requisições barradas e a hora da última. Fica 8 dias.
-- 2. `AnalyzedUsageDay.countedWindows`: as janelas contadas inteiras; abaixo das analisadas, o total do período é piso.
-- 3. Um índice parcial em `Finding` para o último alerta de cada IP da tela (o cliente, o IP e a data), só nas linhas com IP.
--
-- Só acrescenta: uma tabela, uma coluna com padrão, um índice e CHECKs. A imagem anterior do nó continua funcionando neste
-- esquema (a volta de versão não desfaz migrations): ela não lê a tabela nem a coluna nova, o `INSERT` dela no
-- `AnalyzedUsageDay` não cita a coluna (fica 0), e as chaves estrangeiras novas são em cascata (ela apaga o cliente e a
-- fonte sem conhecer a tabela). O índice de `Finding` é parcial: o alerta sem IP não paga por ele.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo. As migrations rodam com a API
-- e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- AlterTable
ALTER TABLE "AnalyzedUsageDay" ADD COLUMN     "countedWindows" INTEGER NOT NULL DEFAULT 0;

-- CreateTable
CREATE TABLE "WafBlockedCount" (
    "tenantId" UUID NOT NULL,
    "sourceId" UUID NOT NULL,
    "day" DATE NOT NULL,
    "value" VARCHAR(64) NOT NULL,
    "rule" VARCHAR(128) NOT NULL,
    "requests" BIGINT NOT NULL,
    "lastAt" TIMESTAMPTZ(3) NOT NULL,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "WafBlockedCount_pkey" PRIMARY KEY ("tenantId","sourceId","day","value","rule")
);

-- CreateIndex
CREATE INDEX "WafBlockedCount_tenantId_day_idx" ON "WafBlockedCount"("tenantId", "day");

-- AddForeignKey
ALTER TABLE "WafBlockedCount" ADD CONSTRAINT "WafBlockedCount_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafBlockedCount" ADD CONSTRAINT "WafBlockedCount_sourceId_tenantId_fkey" FOREIGN KEY ("sourceId", "tenantId") REFERENCES "AwsSource"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- Só contagens, nunca negativas.
ALTER TABLE "AnalyzedUsageDay" ADD CONSTRAINT "AnalyzedUsageDay_counted_check" CHECK ("countedWindows" >= 0);

-- A regra é um nome do WAF (ou `-`); o valor, um endereço ou faixa normalizada da lista (`waf-blocks/waf-values.ts`).
ALTER TABLE "WafBlockedCount" ADD CONSTRAINT "WafBlockedCount_values_check" CHECK (
  "requests" >= 0
  AND "rule" ~ '^[A-Za-z0-9_-]{1,128}$'
  AND "value" ~ '^[0-9a-f.:]{2,45}/[0-9]{1,3}$'
);

-- O último alerta de cada IP da tela Bloqueios (`waf-blocks/block-motive.ts`): o cliente, o IP e o mais recente primeiro.
CREATE INDEX "Finding_tenantId_sourceIp_occurredAt_idx" ON "Finding" ("tenantId", "sourceIp", "occurredAt" DESC) WHERE "sourceIp" IS NOT NULL;

COMMIT;
