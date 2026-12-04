-- Histórico do cliente, a linha de base (03/12/2026, parte 3 de 3 da triagem mais certeira): o que já foi visto nos alertas
-- de cada cliente, para a severidade ajustada dizer "novo para este cliente" (país e rede do login no console, usuário agindo
-- de IP externo, User-Agent nas rotas de login).
--
-- - `TenantBaselineTrack`: desde quando o cliente aprende cada tipo (a primeira observação). Nada é "novo" nos 14 dias
--   seguintes.
-- - `TenantBaseline`: os valores já vistos de cada tipo: o país (`BR`), a rede (`AS64500`) ou um resumo SHA-256 cortado em
--   32 hexadecimais (o usuário e o User-Agent nunca são gravados). Primeira e última vez e em quantas horas foi visto.
--
-- Só acrescenta: duas tabelas novas, nada mais. A imagem anterior do nó continua funcionando neste esquema (a volta de versão
-- não desfaz migrations):
--   - nenhuma coluna, enum ou CHECK que ela usa muda;
--   - as chaves estrangeiras novas são em cascata: ela apaga o cliente sem conhecer as tabelas novas, e o que é dele sai
--     junto;
--   - ela não grava nas tabelas novas, e o expurgo dela não as limpa: o que houver fica parado até a volta da versão.
--
-- A chave composta do valor leva o cliente e o tipo e não se propaga na troca deles (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- CreateTable
CREATE TABLE "TenantBaselineTrack" (
    "tenantId" UUID NOT NULL,
    "kind" VARCHAR(24) NOT NULL,
    "startedAt" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "TenantBaselineTrack_pkey" PRIMARY KEY ("tenantId","kind")
);

-- CreateTable
CREATE TABLE "TenantBaseline" (
    "tenantId" UUID NOT NULL,
    "kind" VARCHAR(24) NOT NULL,
    "value" VARCHAR(64) NOT NULL,
    "firstSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "seenHours" INTEGER NOT NULL DEFAULT 1,

    CONSTRAINT "TenantBaseline_pkey" PRIMARY KEY ("tenantId","kind","value")
);

-- CreateIndex
CREATE INDEX "TenantBaseline_tenantId_kind_lastSeenAt_idx" ON "TenantBaseline"("tenantId", "kind", "lastSeenAt");

-- AddForeignKey
ALTER TABLE "TenantBaselineTrack" ADD CONSTRAINT "TenantBaselineTrack_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TenantBaseline" ADD CONSTRAINT "TenantBaseline_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TenantBaseline" ADD CONSTRAINT "TenantBaseline_tenantId_kind_fkey" FOREIGN KEY ("tenantId", "kind") REFERENCES "TenantBaselineTrack"("tenantId", "kind") ON DELETE CASCADE ON UPDATE RESTRICT;

-- Os tipos de `BASELINE_KINDS` (`src/baseline/baseline-kinds.ts`). Um tipo novo entra aqui numa migration, antes do código
-- que o grava.
ALTER TABLE "TenantBaselineTrack" ADD CONSTRAINT "TenantBaselineTrack_kind_check" CHECK (
  "kind" IN ('login_country', 'login_asn', 'external_actor', 'login_agent')
);

-- O valor é sempre curto e só de letras e algarismos (país, `AS` e o número, ou o resumo em hexadecimal): nada do evento
-- entra como texto.
ALTER TABLE "TenantBaseline" ADD CONSTRAINT "TenantBaseline_value_check" CHECK (
  "value" ~ '^[A-Za-z0-9]{2,64}$' AND "seenHours" >= 1
);

COMMIT;
