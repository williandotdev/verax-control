-- Bloqueios do WAF (só leitura): a tarefa `waf-blocks` do worker lê, pelo papel de leitura de cada conta AWS, as Web
-- ACLs, os IP sets e as regras de impressões digitais de TLS (JA4/JA3), e guarda o que está em cada lista com "na lista
-- desde" e "saiu da lista em".
--
-- 1. `WafRead`: a última leitura de cada conta (o estado, a ação recusada e o resumo das Web ACLs).
-- 2. `WafList`: cada lista (IP set ou regra de impressões digitais), com o uso pelas regras e a origem.
-- 3. `WafListEntry`: os valores de cada lista. Só uma linha ativa por lista e valor (índice parcial abaixo).
--
-- Só acrescenta: três tabelas novas, com os índices, as chaves estrangeiras e os CHECK delas. A imagem anterior do nó
-- continua funcionando neste esquema (a volta de versão não desfaz migrations): nada do que ela usa muda, ela não lê nem
-- grava as tabelas novas, e toda chave estrangeira nova é em cascata, então apagar o cliente ou a conta leva tudo junto
-- sem ela conhecer as tabelas. As chaves com o cliente não se propagam na troca dele (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo.
BEGIN;

-- CreateTable
CREATE TABLE "WafRead" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "cloudAccountId" UUID NOT NULL,
    "state" VARCHAR(24) NOT NULL,
    "deniedAction" VARCHAR(64),
    "readAt" TIMESTAMPTZ(3),
    "attemptedAt" TIMESTAMPTZ(3) NOT NULL,
    "webAcls" JSONB NOT NULL DEFAULT '[]',

    CONSTRAINT "WafRead_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WafList" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "cloudAccountId" UUID NOT NULL,
    "kind" VARCHAR(24) NOT NULL,
    "key" VARCHAR(2100) NOT NULL,
    "name" VARCHAR(128) NOT NULL,
    "description" VARCHAR(256),
    "region" VARCHAR(32) NOT NULL,
    "scope" VARCHAR(16) NOT NULL,
    "awsId" VARCHAR(64),
    "ipVersion" VARCHAR(8),
    "usage" VARCHAR(16) NOT NULL,
    "origin" VARCHAR(24) NOT NULL,
    "protected" BOOLEAN NOT NULL DEFAULT false,
    "usedBy" JSONB NOT NULL DEFAULT '[]',
    "entryCount" INTEGER NOT NULL DEFAULT 0,
    "truncated" BOOLEAN NOT NULL DEFAULT false,
    "firstSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "missingSince" TIMESTAMPTZ(3),

    CONSTRAINT "WafList_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WafListEntry" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "listId" UUID NOT NULL,
    "kind" VARCHAR(8) NOT NULL,
    "value" VARCHAR(64) NOT NULL,
    "firstSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "removedAt" TIMESTAMPTZ(3),

    CONSTRAINT "WafListEntry_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "WafRead_tenantId_idx" ON "WafRead"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "WafRead_cloudAccountId_key" ON "WafRead"("cloudAccountId");

-- CreateIndex
CREATE INDEX "WafList_tenantId_idx" ON "WafList"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "WafList_cloudAccountId_key_key" ON "WafList"("cloudAccountId", "key");

-- CreateIndex
CREATE UNIQUE INDEX "WafList_id_tenantId_key" ON "WafList"("id", "tenantId");

-- CreateIndex
CREATE INDEX "WafListEntry_listId_tenantId_idx" ON "WafListEntry"("listId", "tenantId");

-- CreateIndex
CREATE INDEX "WafListEntry_tenantId_removedAt_idx" ON "WafListEntry"("tenantId", "removedAt");

-- AddForeignKey
ALTER TABLE "WafRead" ADD CONSTRAINT "WafRead_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafRead" ADD CONSTRAINT "WafRead_cloudAccountId_tenantId_fkey" FOREIGN KEY ("cloudAccountId", "tenantId") REFERENCES "CloudAccount"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "WafList" ADD CONSTRAINT "WafList_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafList" ADD CONSTRAINT "WafList_cloudAccountId_tenantId_fkey" FOREIGN KEY ("cloudAccountId", "tenantId") REFERENCES "CloudAccount"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "WafListEntry" ADD CONSTRAINT "WafListEntry_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafListEntry" ADD CONSTRAINT "WafListEntry_listId_tenantId_fkey" FOREIGN KEY ("listId", "tenantId") REFERENCES "WafList"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- Os valores de `@verax/shared` (`waf-blocks.ts`).
ALTER TABLE "WafRead" ADD CONSTRAINT "WafRead_values_check" CHECK (
  "state" IN ('ok', 'partial', 'permission_missing', 'failed')
  AND jsonb_typeof("webAcls") = 'array'
);

ALTER TABLE "WafList" ADD CONSTRAINT "WafList_values_check" CHECK (
  "kind" IN ('ip_set', 'fingerprint_rule')
  AND "scope" IN ('REGIONAL', 'CLOUDFRONT')
  AND "usage" IN ('allow', 'block', 'challenge', 'count', 'unused')
  AND "origin" IN ('customer_automation', 'customer_manual', 'verax')
  AND ("ipVersion" IS NULL OR "ipVersion" IN ('IPV4', 'IPV6'))
  AND jsonb_typeof("usedBy") = 'array'
  AND "entryCount" >= 0
  AND btrim("name") <> ''
);

ALTER TABLE "WafListEntry" ADD CONSTRAINT "WafListEntry_values_check" CHECK (
  "kind" IN ('ip', 'ja4', 'ja3')
  AND btrim("value") <> ''
  AND ("removedAt" IS NULL OR "removedAt" >= "firstSeenAt")
);

-- Uma linha ativa por lista e valor: o valor que sai e volta ganha outra linha (o histórico fica).
CREATE UNIQUE INDEX "WafListEntry_active_key" ON "WafListEntry" ("listId", "value") WHERE "removedAt" IS NULL;

COMMIT;
