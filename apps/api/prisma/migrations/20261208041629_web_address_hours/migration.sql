-- Os relatórios padrão do balanceador (07/12/2026): todo o tráfego de cada ALB por endereço e hora, para os principais IPs
-- e a análise de cada um.
--
-- `WebAddressHour`: por balanceador, hora e endereço (o IPv4 ou o /64 do IPv6; `*` junta a CDN e o proxy, cujo endereço é
-- o da borda), as contagens (requisições, classes de status, 404, barradas, ambíguas, falhas de login, sondas, ferramentas,
-- sem user agent), as requisições de cada intervalo de 5 minutos da hora, até 5 rotas mascaradas e até 3 famílias de user
-- agent (com 4xx, 5xx e barradas), os métodos, as ferramentas, a primeira e a última vez e dois mapas de bits que estimam os
-- distintos (rotas e user agents; o resumo não volta à rota nem ao user agent). Só o agregado: nenhuma linha de log.
-- A tarefa `web-logs` deixa, de cada balanceador em cada hora, só os maiores por requisições e por suspeita; o expurgo tira o
-- que passou de 35 dias.
--
-- Só acrescenta: uma tabela nova. A imagem anterior do nó continua funcionando neste esquema (a volta de versão não desfaz
-- migrations): ela não conhece a tabela, as chaves estrangeiras são em cascata (ela apaga fonte, conta e cliente sem
-- conhecer a tabela) e o que houver fica parado até a volta da versão.
--
-- A chave composta leva o cliente e não se propaga na troca dele (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- CreateTable
CREATE TABLE "WebAddressHour" (
    "tenantId" UUID NOT NULL,
    "sourceId" UUID NOT NULL,
    "hourStart" TIMESTAMPTZ(3) NOT NULL,
    "address" VARCHAR(49) NOT NULL,
    "clientClass" VARCHAR(16) NOT NULL,
    "country" CHAR(2) NOT NULL,
    "requests" INTEGER NOT NULL,
    "s2xx" INTEGER NOT NULL,
    "s3xx" INTEGER NOT NULL,
    "s4xx" INTEGER NOT NULL,
    "s404" INTEGER NOT NULL,
    "s5xx" INTEGER NOT NULL,
    "blocked" INTEGER NOT NULL,
    "ambiguous" INTEGER NOT NULL,
    "loginFailures" INTEGER NOT NULL,
    "probes" INTEGER NOT NULL,
    "tools" INTEGER NOT NULL,
    "noAgent" INTEGER NOT NULL,
    "slots" INTEGER[],
    "routeSketch" bit(1024) NOT NULL,
    "agentSketch" bit(256) NOT NULL,
    "methods" JSONB NOT NULL,
    "routes" JSONB NOT NULL,
    "agents" JSONB NOT NULL,
    "toolNames" JSONB NOT NULL,
    "firstSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "WebAddressHour_pkey" PRIMARY KEY ("tenantId","sourceId","hourStart","address")
);

-- CreateIndex
CREATE INDEX "WebAddressHour_tenantId_hourStart_idx" ON "WebAddressHour"("tenantId", "hourStart");

-- CreateIndex
CREATE INDEX "WebAddressHour_tenantId_address_hourStart_idx" ON "WebAddressHour"("tenantId", "address", "hourStart");

-- AddForeignKey
ALTER TABLE "WebAddressHour" ADD CONSTRAINT "WebAddressHour_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WebAddressHour" ADD CONSTRAINT "WebAddressHour_sourceId_tenantId_fkey" FOREIGN KEY ("sourceId", "tenantId") REFERENCES "AwsSource"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

-- O endereço é a chave do motor (`weblogs/ip.ts`, `clientKeyOf`) ou `*` (só com a classe `proxy`); as rotas são as
-- mascaradas (`weblogs/path.ts`), no máximo 5; as famílias, no máximo 3; os intervalos, 12.
ALTER TABLE "WebAddressHour" ADD CONSTRAINT "WebAddressHour_values_check" CHECK (
  "country" ~ '^[A-Z]{2}$'
  AND mod(extract(epoch FROM "hourStart"), 3600) = 0
  AND (
    ("address" = '*' AND "clientClass" = 'proxy')
    OR ("clientClass" IN ('direct', 'private', 'unverified')
      AND ("address" ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' OR "address" ~ '^[0-9a-f:]{2,45}/64$'))
  )
  AND "requests" >= 1 AND "s2xx" >= 0 AND "s3xx" >= 0 AND "s4xx" >= 0 AND "s404" >= 0 AND "s5xx" >= 0
  AND "blocked" >= 0 AND "ambiguous" >= 0 AND "loginFailures" >= 0 AND "probes" >= 0 AND "tools" >= 0
  AND "noAgent" >= 0 AND "s404" <= "s4xx"
  AND "slots" IS NOT NULL AND cardinality("slots") = 12
  AND "firstSeenAt" <= "lastSeenAt"
  AND jsonb_typeof("methods") = 'array' AND jsonb_array_length("methods") <= 16
  AND jsonb_typeof("routes") = 'array' AND jsonb_array_length("routes") <= 5 AND octet_length("routes"::text) <= 4096
  AND jsonb_typeof("agents") = 'array' AND jsonb_array_length("agents") <= 3
  AND jsonb_typeof("toolNames") = 'array' AND jsonb_array_length("toolNames") <= 3
  AND octet_length("toolNames"::text) <= 128
);

COMMIT;
