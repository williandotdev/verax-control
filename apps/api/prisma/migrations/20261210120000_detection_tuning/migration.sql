-- Os parâmetros dos casos de uso do padrão da Verax por cliente (os "multiplicadores", 08/12/2026): quantas falhas e em
-- quanto tempo, por exemplo, nas regras de login do motor dos logs do balanceador. O worker lê o ajuste ligado a cada
-- passagem e usa os valores no lugar dos padrões; sem linha (ou desligado), vale o padrão.
--
-- Só acrescenta: uma tabela nova, com o índice, a chave estrangeira e o CHECK dela. A imagem anterior do nó continua
-- funcionando neste esquema (a volta de versão não desfaz migrations): ela não lê nem grava a tabela nova, e a chave
-- estrangeira é em cascata, então apagar o cliente leva tudo junto sem ela conhecer a tabela.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo. As migrations rodam com a API
-- e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- CreateTable
CREATE TABLE "DetectionTuning" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "scenarioId" VARCHAR(16) NOT NULL,
    "values" JSONB NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdBy" VARCHAR(64),
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,
    "updatedBy" VARCHAR(64),

    CONSTRAINT "DetectionTuning_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "DetectionTuning_tenantId_scenarioId_key" ON "DetectionTuning"("tenantId", "scenarioId");

-- AddForeignKey
ALTER TABLE "DetectionTuning" ADD CONSTRAINT "DetectionTuning_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- O caso de uso é um ID do catálogo; os valores, um objeto de até 4 KB, com o formato conferido por schema na API e no
-- worker (`@verax/shared`, `detection-tuning.ts`).
ALTER TABLE "DetectionTuning" ADD CONSTRAINT "DetectionTuning_values_check" CHECK (
  "scenarioId" ~ '^SC-[0-9]{4}$'
  AND jsonb_typeof("values") = 'object'
  AND octet_length("values"::text) <= 4096
);

COMMIT;
