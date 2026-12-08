-- Prazo de orientação do incidente crítico (08/12/2026, `packages/shared/src/incident-guidance.ts`): quando o incidente
-- ficou crítico pela primeira vez (o relógio começa), o prazo de 4 horas úteis já calculado, e a orientação da Verax ao
-- cliente (quando, o texto e quem registrou). Só acrescenta colunas anuláveis, índices e uma checagem que as linhas de
-- hoje (todas nulas) já cumprem: a imagem anterior do nó não lê nem grava nada disso. Sem preenchimento retroativo: o
-- incidente que já era crítico antes desta versão fica sem prazo.

-- AlterTable
ALTER TABLE "Incident" ADD COLUMN "criticalSince" TIMESTAMPTZ(3),
ADD COLUMN "guidanceAt" TIMESTAMPTZ(3),
ADD COLUMN "guidanceById" TEXT,
ADD COLUMN "guidanceDueAt" TIMESTAMPTZ(3),
ADD COLUMN "guidanceNote" VARCHAR(1000);

-- CreateIndex
CREATE INDEX "Incident_tenantId_guidanceDueAt_idx" ON "Incident"("tenantId", "guidanceDueAt");

-- CreateIndex
CREATE INDEX "Incident_tenantId_criticalSince_idx" ON "Incident"("tenantId", "criticalSince");

-- CreateIndex
CREATE INDEX "Incident_guidanceById_idx" ON "Incident"("guidanceById");

-- AddForeignKey
ALTER TABLE "Incident" ADD CONSTRAINT "Incident_guidanceById_fkey" FOREIGN KEY ("guidanceById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- O prazo anda junto com o começo do relógio, e a orientação só existe com prazo e com o texto.
ALTER TABLE "Incident" ADD CONSTRAINT "Incident_guidance_check" CHECK (
  ("criticalSince" IS NULL) = ("guidanceDueAt" IS NULL)
  AND ("guidanceAt" IS NULL OR "guidanceDueAt" IS NOT NULL)
  AND (("guidanceAt" IS NULL) = ("guidanceNote" IS NULL))
);
