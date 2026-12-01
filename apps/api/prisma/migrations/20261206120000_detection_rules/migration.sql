-- Regras de detecção por cliente (fatia 1): os detectores são do produto (o limite de requisições por rota nos logs do
-- ALB e o endereço de uma lista de IOCs), e o que é de cada cliente é dado destas tabelas, cadastrado pela equipe da
-- Verax e relido pelo worker a cada passagem.
--
-- 1. `DetectionRule`: a regra, com o tipo, a configuração (JSON conferido por schema na API e no worker), o nível, a
--    técnica do MITRE, o modo (observar ou alertar, com o fim da observação) e a contagem do que o worker viu.
-- 2. `DetectionList` e `DetectionListEntry`: as listas de valores literais (endereço ou faixa, JA4, domínio, texto) e
--    os valores, normalizados pelo tipo da lista.
--
-- Só acrescenta: três tabelas novas, com os índices, as chaves estrangeiras e os CHECK delas. A imagem anterior do nó
-- continua funcionando neste esquema (a volta de versão não desfaz migrations): nenhuma coluna, enum ou CHECK que ela usa
-- muda; ela não lê nem grava as tabelas novas; e toda chave estrangeira nova é em cascata, então apagar o cliente leva
-- tudo junto sem ela conhecer as tabelas. A chave do valor leva o cliente e não se propaga na troca dele
-- (`ON UPDATE RESTRICT`): nada cruza de um cliente para outro.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo, e uma falha no meio deixaria
-- metade do esquema. As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- CreateTable
CREATE TABLE "DetectionRule" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "kind" VARCHAR(32) NOT NULL,
    "name" VARCHAR(80) NOT NULL,
    "spec" JSONB NOT NULL,
    "level" SMALLINT NOT NULL,
    "mitre" VARCHAR(9),
    "mode" VARCHAR(16) NOT NULL DEFAULT 'alert',
    "observeUntil" TIMESTAMPTZ(3),
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "matchCount" INTEGER NOT NULL DEFAULT 0,
    "lastMatchAt" TIMESTAMPTZ(3),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdBy" VARCHAR(64),
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,
    "updatedBy" VARCHAR(64),

    CONSTRAINT "DetectionRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DetectionList" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "name" VARCHAR(80) NOT NULL,
    "kind" VARCHAR(16) NOT NULL,
    "purpose" VARCHAR(16) NOT NULL,
    "description" VARCHAR(200),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdBy" VARCHAR(64),
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,
    "updatedBy" VARCHAR(64),

    CONSTRAINT "DetectionList_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DetectionListEntry" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "listId" UUID NOT NULL,
    "value" VARCHAR(256) NOT NULL,
    "note" VARCHAR(120),
    "expiresAt" TIMESTAMPTZ(3),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdBy" VARCHAR(64),

    CONSTRAINT "DetectionListEntry_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "DetectionRule_tenantId_idx" ON "DetectionRule"("tenantId");

-- CreateIndex
CREATE INDEX "DetectionList_tenantId_idx" ON "DetectionList"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "DetectionList_id_tenantId_key" ON "DetectionList"("id", "tenantId");

-- CreateIndex
CREATE INDEX "DetectionListEntry_listId_tenantId_idx" ON "DetectionListEntry"("listId", "tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "DetectionListEntry_tenantId_listId_value_key" ON "DetectionListEntry"("tenantId", "listId", "value");

-- AddForeignKey
ALTER TABLE "DetectionRule" ADD CONSTRAINT "DetectionRule_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionList" ADD CONSTRAINT "DetectionList_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionListEntry" ADD CONSTRAINT "DetectionListEntry_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DetectionListEntry" ADD CONSTRAINT "DetectionListEntry_listId_tenantId_fkey" FOREIGN KEY ("listId", "tenantId") REFERENCES "DetectionList"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- Os valores de `@verax/shared` (`detection-rules.ts`). A configuração é um objeto com a versão dela, de até 8 KB; o
-- formato de cada versão a API e o worker conferem por schema. O teto de 50 regras por cliente é da API (com lock).
ALTER TABLE "DetectionRule" ADD CONSTRAINT "DetectionRule_values_check" CHECK (
  "kind" IN ('route_rate', 'ioc_match')
  AND btrim("name") <> ''
  AND jsonb_typeof("spec") = 'object'
  AND jsonb_typeof("spec" -> 'specVersion') = 'number'
  AND octet_length("spec"::text) <= 8192
  AND "level" >= 5 AND "level" <= 12
  AND ("mitre" IS NULL OR "mitre" ~ '^T[0-9]{4}(\.[0-9]{3})?$')
  AND "mode" IN ('observe', 'alert')
  AND "matchCount" >= 0
);

ALTER TABLE "DetectionList" ADD CONSTRAINT "DetectionList_values_check" CHECK (
  "kind" IN ('ip_cidr', 'ja4', 'domain', 'string')
  AND "purpose" IN ('ioc', 'allow')
  AND btrim("name") <> ''
);

-- O valor já chega normalizado (sem espaço nas pontas). A validade de até 365 dias conta da inclusão, com um dia de folga
-- para a diferença entre relógios.
ALTER TABLE "DetectionListEntry" ADD CONSTRAINT "DetectionListEntry_values_check" CHECK (
  btrim("value") <> ''
  AND "value" = btrim("value")
  AND ("expiresAt" IS NULL OR "expiresAt" <= "createdAt" + interval '366 days')
);

COMMIT;
