-- Bloqueio de IP no WAF com aprovação (degraus 1 e 2): o interruptor por cliente (`WafBlockSettings`, nasce
-- desligado), a pilha `verax-control-blocker` de cada conta como a tarefa `waf-block` a leu (`WafBlocker`) e os IPs que
-- a Verax pôs nas listas dela (`WafBlock`), com quem aprovou, o prazo e o resultado.
--
-- Só acrescenta: três tabelas novas, com os índices, as chaves estrangeiras e os CHECK delas. A imagem anterior do nó
-- continua funcionando neste esquema: nada do que ela usa muda, ela não lê nem grava as tabelas novas, e toda chave
-- estrangeira nova é em cascata. O alerta de origem fica sem chave estrangeira: ele sai no expurgo, e o registro do
-- bloqueio fica.
--
-- Numa transação só (BEGIN e COMMIT).
BEGIN;

-- CreateTable
CREATE TABLE "WafBlockSettings" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,
    "updatedBy" VARCHAR(64),

    CONSTRAINT "WafBlockSettings_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WafBlocker" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "cloudAccountId" UUID NOT NULL,
    "state" VARCHAR(16) NOT NULL,
    "setsTag" VARCHAR(256),
    "error" VARCHAR(64),
    "checkedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "WafBlocker_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WafBlock" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "cloudAccountId" UUID NOT NULL,
    "entry" VARCHAR(64) NOT NULL,
    "ipVersion" VARCHAR(8) NOT NULL,
    "mode" VARCHAR(16) NOT NULL DEFAULT 'block',
    "state" VARCHAR(16) NOT NULL,
    "findingId" UUID,
    "ruleId" VARCHAR(16),
    "evidence" JSONB NOT NULL DEFAULT '{}',
    "guards" JSONB NOT NULL DEFAULT '[]',
    "automatic" BOOLEAN NOT NULL DEFAULT false,
    "sharedConfirmed" BOOLEAN NOT NULL DEFAULT false,
    "approvedBy" VARCHAR(64),
    "approvedAt" TIMESTAMPTZ(3) NOT NULL,
    "durationMinutes" INTEGER NOT NULL,
    "expiresAt" TIMESTAMPTZ(3) NOT NULL,
    "appliedAt" TIMESTAMPTZ(3),
    "removalReason" VARCHAR(16),
    "removedBy" VARCHAR(64),
    "removedAt" TIMESTAMPTZ(3),
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "lastError" VARCHAR(64),

    CONSTRAINT "WafBlock_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "WafBlockSettings_tenantId_key" ON "WafBlockSettings"("tenantId");

-- CreateIndex
CREATE INDEX "WafBlocker_tenantId_idx" ON "WafBlocker"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "WafBlocker_cloudAccountId_key" ON "WafBlocker"("cloudAccountId");

-- CreateIndex
CREATE INDEX "WafBlock_tenantId_state_idx" ON "WafBlock"("tenantId", "state");

-- CreateIndex
CREATE INDEX "WafBlock_cloudAccountId_state_idx" ON "WafBlock"("cloudAccountId", "state");

-- CreateIndex
CREATE INDEX "WafBlock_tenantId_entry_idx" ON "WafBlock"("tenantId", "entry");

-- AddForeignKey
ALTER TABLE "WafBlockSettings" ADD CONSTRAINT "WafBlockSettings_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafBlocker" ADD CONSTRAINT "WafBlocker_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafBlocker" ADD CONSTRAINT "WafBlocker_cloudAccountId_tenantId_fkey" FOREIGN KEY ("cloudAccountId", "tenantId") REFERENCES "CloudAccount"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "WafBlock" ADD CONSTRAINT "WafBlock_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WafBlock" ADD CONSTRAINT "WafBlock_cloudAccountId_tenantId_fkey" FOREIGN KEY ("cloudAccountId", "tenantId") REFERENCES "CloudAccount"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- Os valores de `@verax/shared` (`waf-blocking.ts`).
ALTER TABLE "WafBlocker" ADD CONSTRAINT "WafBlocker_values_check" CHECK ("state" IN ('ready', 'missing', 'error'));

ALTER TABLE "WafBlock" ADD CONSTRAINT "WafBlock_values_check" CHECK (
  "ipVersion" IN ('IPV4', 'IPV6')
  AND "mode" IN ('block', 'challenge')
  AND "state" IN ('pending', 'active', 'removing', 'removed', 'failed')
  AND ("removalReason" IS NULL OR "removalReason" IN ('expired', 'undo', 'undo_all', 'canary', 'breaker'))
  AND "durationMinutes" BETWEEN 1 AND 1440
  AND "expiresAt" > "approvedAt"
  AND "attempts" >= 0
  -- Só um endereço único: /32 no IPv4, /128 no IPv6 (nunca uma faixa).
  AND (("ipVersion" = 'IPV4' AND "entry" LIKE '%/32') OR ("ipVersion" = 'IPV6' AND "entry" LIKE '%/128'))
);

-- Uma entrada aberta por conta, endereço e modo: dois pedidos ao mesmo tempo não viram duas.
CREATE UNIQUE INDEX "WafBlock_open_key" ON "WafBlock" ("cloudAccountId", "entry", "mode")
  WHERE "state" IN ('pending', 'active', 'removing');

COMMIT;
