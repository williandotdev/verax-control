-- Mapa de riscos e diagnóstico de maturidade (playbook do vCISO). Só acrescenta: quatro tabelas novas, do cliente, com os
-- CHECKs dos valores do contrato (`packages/shared/src/risks.ts` e `maturity.ts`). Nada existente muda.
-- CreateTable
CREATE TABLE "Risk" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "title" VARCHAR(120) NOT NULL,
    "description" VARCHAR(1000) NOT NULL DEFAULT '',
    "category" VARCHAR(24) NOT NULL,
    "probability" SMALLINT NOT NULL,
    "impact" SMALLINT NOT NULL,
    "owner" VARCHAR(120) NOT NULL,
    "treatment" VARCHAR(16) NOT NULL,
    "status" VARCHAR(16) NOT NULL DEFAULT 'open',
    "sourceKind" VARCHAR(16) NOT NULL DEFAULT 'manual',
    "sourceRef" VARCHAR(160),
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "Risk_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskComment" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "riskId" UUID NOT NULL,
    "authorId" TEXT NOT NULL,
    "body" VARCHAR(1000) NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RiskComment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskReview" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "reviewedById" TEXT NOT NULL,
    "reviewedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "note" VARCHAR(1000),
    "riskCount" INTEGER NOT NULL,
    "changes" JSONB NOT NULL DEFAULT '[]',
    "snapshot" JSONB NOT NULL DEFAULT '[]',

    CONSTRAINT "RiskReview_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "MaturityAssessment" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "kind" VARCHAR(16) NOT NULL,
    "questionnaireVersion" INTEGER NOT NULL,
    "answers" JSONB NOT NULL,
    "summary" VARCHAR(1000),
    "assessedById" TEXT NOT NULL,
    "assessedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "MaturityAssessment_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Risk_tenantId_status_idx" ON "Risk"("tenantId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "Risk_id_tenantId_key" ON "Risk"("id", "tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "Risk_tenantId_sourceKind_sourceRef_key" ON "Risk"("tenantId", "sourceKind", "sourceRef");

-- CreateIndex
CREATE INDEX "RiskComment_tenantId_riskId_createdAt_idx" ON "RiskComment"("tenantId", "riskId", "createdAt");

-- CreateIndex
CREATE INDEX "RiskReview_tenantId_reviewedAt_idx" ON "RiskReview"("tenantId", "reviewedAt");

-- CreateIndex
CREATE INDEX "MaturityAssessment_tenantId_assessedAt_idx" ON "MaturityAssessment"("tenantId", "assessedAt");

-- AddForeignKey
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskComment" ADD CONSTRAINT "RiskComment_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskComment" ADD CONSTRAINT "RiskComment_riskId_tenantId_fkey" FOREIGN KEY ("riskId", "tenantId") REFERENCES "Risk"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "RiskComment" ADD CONSTRAINT "RiskComment_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskReview" ADD CONSTRAINT "RiskReview_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskReview" ADD CONSTRAINT "RiskReview_reviewedById_fkey" FOREIGN KEY ("reviewedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MaturityAssessment" ADD CONSTRAINT "MaturityAssessment_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "MaturityAssessment" ADD CONSTRAINT "MaturityAssessment_assessedById_fkey" FOREIGN KEY ("assessedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;


-- Os valores de texto do contrato e a escala de 1 a 5.
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_category_check" CHECK ("category" IN ('access', 'data', 'cloud', 'application', 'third_party', 'compliance', 'continuity', 'people'));
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_treatment_check" CHECK ("treatment" IN ('mitigate', 'accept', 'transfer', 'avoid'));
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_status_check" CHECK ("status" IN ('open', 'in_treatment', 'monitoring', 'closed'));
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_sourceKind_check" CHECK ("sourceKind" IN ('manual', 'posture'));
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_probability_check" CHECK ("probability" BETWEEN 1 AND 5);
ALTER TABLE "Risk" ADD CONSTRAINT "Risk_impact_check" CHECK ("impact" BETWEEN 1 AND 5);
ALTER TABLE "MaturityAssessment" ADD CONSTRAINT "MaturityAssessment_kind_check" CHECK ("kind" IN ('initial', 'reassessment'));
