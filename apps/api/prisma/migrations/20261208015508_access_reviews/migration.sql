-- Revisão trimestral dos acessos privilegiados (playbook: "a cada trimestre, revisão dos acessos privilegiados").
--
-- 1. `AccessReview`: cada campanha do cliente (em andamento ou concluída), quem iniciou e quem concluiu (id e nome do
--    momento, sem chave estrangeira para o usuário) e as lacunas da foto.
-- 2. `AccessReviewItem`: a foto das identidades privilegiadas da campanha, só o mínimo (tipo, conta, ARN ou nome e os
--    motivos), e a decisão do administrador do cliente.
--
-- Só acrescenta: duas tabelas novas, com os índices, as chaves estrangeiras e os CHECK delas, e um índice parcial único
-- (uma campanha em andamento por cliente). A imagem anterior do nó continua funcionando neste esquema: ela não lê nem
-- grava as tabelas novas, e as chaves estrangeiras novas são em cascata, então apagar o cliente leva tudo junto sem ela
-- conhecer as tabelas. A chave da identidade com a revisão não se propaga na troca do cliente (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo.
BEGIN;

-- CreateTable
CREATE TABLE "AccessReview" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "status" VARCHAR(16) NOT NULL DEFAULT 'in_progress',
    "startedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedById" VARCHAR(64),
    "startedByName" VARCHAR(120) NOT NULL,
    "completedAt" TIMESTAMPTZ(3),
    "completedById" VARCHAR(64),
    "completedByName" VARCHAR(120),
    "gaps" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "AccessReview_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AccessReviewItem" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "reviewId" UUID NOT NULL,
    "kind" VARCHAR(24) NOT NULL,
    "accountId" VARCHAR(64),
    "identifier" VARCHAR(512) NOT NULL,
    "label" VARCHAR(256) NOT NULL,
    "reasons" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "decision" VARCHAR(8),
    "justification" VARCHAR(280),
    "decidedAt" TIMESTAMPTZ(3),
    "decidedById" VARCHAR(64),
    "decidedByName" VARCHAR(120),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AccessReviewItem_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AccessReview_tenantId_startedAt_idx" ON "AccessReview"("tenantId", "startedAt" DESC);

-- CreateIndex
CREATE INDEX "AccessReview_tenantId_status_completedAt_idx" ON "AccessReview"("tenantId", "status", "completedAt" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "AccessReview_id_tenantId_key" ON "AccessReview"("id", "tenantId");

-- CreateIndex
CREATE INDEX "AccessReviewItem_tenantId_reviewId_idx" ON "AccessReviewItem"("tenantId", "reviewId");

-- CreateIndex
CREATE UNIQUE INDEX "AccessReviewItem_reviewId_kind_identifier_key" ON "AccessReviewItem"("reviewId", "kind", "identifier");

-- AddForeignKey
ALTER TABLE "AccessReview" ADD CONSTRAINT "AccessReview_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_reviewId_tenantId_fkey" FOREIGN KEY ("reviewId", "tenantId") REFERENCES "AccessReview"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Uma campanha em andamento por cliente: iniciar duas ao mesmo tempo dá 409 na segunda.
CREATE UNIQUE INDEX "AccessReview_one_in_progress_key" ON "AccessReview"("tenantId") WHERE "status" = 'in_progress';

ALTER TABLE "AccessReview" ADD CONSTRAINT "AccessReview_status_check"
    CHECK ("status" IN ('in_progress', 'completed'));
-- Concluída tem data e nome de quem concluiu; em andamento, nenhum dos dois.
ALTER TABLE "AccessReview" ADD CONSTRAINT "AccessReview_completed_check"
    CHECK (("status" = 'completed') = ("completedAt" IS NOT NULL AND "completedByName" IS NOT NULL));

ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_kind_check"
    CHECK ("kind" IN ('aws_root', 'iam_user', 'iam_role', 'iam_group', 'cloudflare_member', 'panel_admin'));
ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_decision_check"
    CHECK ("decision" IS NULL OR "decision" IN ('keep', 'remove'));
-- "Manter" sempre com justificativa; toda decisão com data e nome de quem decidiu.
ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_keep_justified_check"
    CHECK ("decision" IS DISTINCT FROM 'keep' OR coalesce(char_length(btrim("justification")), 0) >= 3);
ALTER TABLE "AccessReviewItem" ADD CONSTRAINT "AccessReviewItem_decided_check"
    CHECK (("decision" IS NULL) = ("decidedAt" IS NULL) AND ("decision" IS NULL) = ("decidedByName" IS NULL));

COMMIT;
