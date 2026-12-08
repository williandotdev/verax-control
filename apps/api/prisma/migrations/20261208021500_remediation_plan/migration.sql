-- Plano de correções e aceite de risco (08/12/2026): as ações de correção (`RemediationAction`), o histórico de cada
-- uma (`RemediationEvent`) e os riscos que o cliente aceitou (`RiskAcceptance`).
--
-- Só acrescenta: quatro tipos e três tabelas novas, com os índices, as chaves estrangeiras e os CHECK delas. A imagem
-- anterior do nó continua funcionando neste esquema: nada do que ela usa muda e ela não lê nem grava as tabelas novas.
--
-- Numa transação só (BEGIN e COMMIT).
BEGIN;

CREATE TYPE "RemediationStatus" AS ENUM ('todo', 'in_progress', 'done', 'cancelled');

-- CreateEnum
CREATE TYPE "RemediationPriority" AS ENUM ('critical', 'high', 'medium', 'low');

-- CreateEnum
CREATE TYPE "RemediationOrigin" AS ENUM ('posture_finding', 'incident', 'risk', 'access_review', 'manual');

-- CreateEnum
CREATE TYPE "RiskSubjectKind" AS ENUM ('posture_finding', 'risk');

-- CreateTable
CREATE TABLE "RemediationAction" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "title" VARCHAR(120) NOT NULL,
    "description" VARCHAR(1000) NOT NULL DEFAULT '',
    "priority" "RemediationPriority" NOT NULL,
    "originKind" "RemediationOrigin" NOT NULL,
    "originId" VARCHAR(4300),
    "originLabel" VARCHAR(500),
    "assigneeId" TEXT,
    "dueDate" DATE NOT NULL,
    "targetMonth" CHAR(7) NOT NULL,
    "status" "RemediationStatus" NOT NULL DEFAULT 'todo',
    "completedAt" TIMESTAMPTZ(3),
    "createdById" TEXT,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "RemediationAction_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RemediationEvent" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "actionId" UUID NOT NULL,
    "actorId" VARCHAR(64),
    "actorName" VARCHAR(200),
    "kind" VARCHAR(16) NOT NULL,
    "changes" JSONB NOT NULL DEFAULT '[]',
    "note" VARCHAR(500),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RemediationEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskAcceptance" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "subjectKind" "RiskSubjectKind" NOT NULL,
    "subjectId" VARCHAR(4300) NOT NULL,
    "subjectLabel" VARCHAR(500) NOT NULL,
    "justification" VARCHAR(1000) NOT NULL,
    "acceptedById" TEXT,
    "acceptedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMPTZ(3) NOT NULL,
    "revokedAt" TIMESTAMPTZ(3),
    "revokedById" TEXT,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "RiskAcceptance_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "RemediationAction_tenantId_status_dueDate_idx" ON "RemediationAction"("tenantId", "status", "dueDate");

-- CreateIndex
CREATE INDEX "RemediationAction_tenantId_targetMonth_idx" ON "RemediationAction"("tenantId", "targetMonth");

-- CreateIndex
CREATE INDEX "RemediationAction_tenantId_originKind_idx" ON "RemediationAction"("tenantId", "originKind");

-- CreateIndex
CREATE INDEX "RemediationAction_assigneeId_idx" ON "RemediationAction"("assigneeId");

-- CreateIndex
CREATE INDEX "RemediationAction_createdById_idx" ON "RemediationAction"("createdById");

-- CreateIndex
CREATE UNIQUE INDEX "RemediationAction_id_tenantId_key" ON "RemediationAction"("id", "tenantId");

-- CreateIndex
CREATE INDEX "RemediationEvent_tenantId_actionId_createdAt_idx" ON "RemediationEvent"("tenantId", "actionId", "createdAt");

-- CreateIndex
CREATE INDEX "RiskAcceptance_tenantId_subjectKind_expiresAt_idx" ON "RiskAcceptance"("tenantId", "subjectKind", "expiresAt");

-- CreateIndex
CREATE INDEX "RiskAcceptance_acceptedById_idx" ON "RiskAcceptance"("acceptedById");

-- CreateIndex
CREATE INDEX "RiskAcceptance_revokedById_idx" ON "RiskAcceptance"("revokedById");

-- AddForeignKey
ALTER TABLE "RemediationAction" ADD CONSTRAINT "RemediationAction_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemediationAction" ADD CONSTRAINT "RemediationAction_assigneeId_fkey" FOREIGN KEY ("assigneeId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemediationAction" ADD CONSTRAINT "RemediationAction_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemediationEvent" ADD CONSTRAINT "RemediationEvent_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemediationEvent" ADD CONSTRAINT "RemediationEvent_actionId_tenantId_fkey" FOREIGN KEY ("actionId", "tenantId") REFERENCES "RemediationAction"("id", "tenantId") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAcceptance" ADD CONSTRAINT "RiskAcceptance_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAcceptance" ADD CONSTRAINT "RiskAcceptance_acceptedById_fkey" FOREIGN KEY ("acceptedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskAcceptance" ADD CONSTRAINT "RiskAcceptance_revokedById_fkey" FOREIGN KEY ("revokedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- O mês do plano é `AAAA-MM`; a ação feita tem a data de quando foi feita.
ALTER TABLE "RemediationAction" ADD CONSTRAINT "RemediationAction_values_check" CHECK (
    "targetMonth" ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'
    AND ("status" <> 'done' OR "completedAt" IS NOT NULL)
    AND ("originKind" = 'manual' OR "originId" IS NOT NULL)
);

ALTER TABLE "RemediationEvent" ADD CONSTRAINT "RemediationEvent_kind_check" CHECK (
    "kind" IN ('created', 'planned', 'assigned', 'status')
);

-- Validade de até 12 meses (com um dia de folga para o fuso), sempre depois do aceite.
ALTER TABLE "RiskAcceptance" ADD CONSTRAINT "RiskAcceptance_validity_check" CHECK (
    "expiresAt" > "acceptedAt"
    AND "expiresAt" <= "acceptedAt" + INTERVAL '12 months 1 day'
    AND ("revokedAt" IS NULL OR "revokedAt" >= "acceptedAt")
);

COMMIT;
