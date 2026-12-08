-- Histórico do incidente (08/12/2026, `packages/shared/src/incident-history.ts`): os eventos de cada incidente (a
-- confirmação, a mudança de status, a troca de responsável, os alertas que entraram ou saíram, os comentários, a
-- conclusão com a observação obrigatória e a reabertura), com quem fez e quando.
--
-- Só acrescenta: uma tabela nova, com os índices, as chaves estrangeiras e o CHECK dela, e o índice único
-- ("id", "tenantId") do incidente, alvo da chave composta (o evento é sempre do mesmo cliente do incidente). O id já é
-- único: o índice novo nunca recusa uma linha que existe. A imagem anterior do nó continua funcionando neste esquema: não
-- lê nem grava a tabela nova, e o expurgo dela leva os eventos em cascata com o incidente. Sem preenchimento retroativo:
-- o histórico do incidente de antes mostra só o que ficou nele (a confirmação, a orientação e a data da conclusão).
--
-- Numa transação só (BEGIN e COMMIT).
BEGIN;

-- CreateTable
CREATE TABLE "IncidentEvent" (
    "id" UUID NOT NULL,
    "tenantId" UUID NOT NULL,
    "incidentId" UUID NOT NULL,
    "actorId" VARCHAR(64),
    "actorName" VARCHAR(200),
    "kind" VARCHAR(24) NOT NULL,
    "changes" JSONB NOT NULL DEFAULT '[]',
    "note" VARCHAR(2000),
    "findingCount" INTEGER,
    "triageOpId" UUID,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "IncidentEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "IncidentEvent_tenantId_incidentId_createdAt_idx" ON "IncidentEvent"("tenantId", "incidentId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "IncidentEvent_triageOpId_kind_key" ON "IncidentEvent"("triageOpId", "kind");

-- CreateIndex
CREATE UNIQUE INDEX "Incident_id_tenantId_key" ON "Incident"("id", "tenantId");

-- AddForeignKey
ALTER TABLE "IncidentEvent" ADD CONSTRAINT "IncidentEvent_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IncidentEvent" ADD CONSTRAINT "IncidentEvent_incidentId_tenantId_fkey" FOREIGN KEY ("incidentId", "tenantId") REFERENCES "Incident"("id", "tenantId") ON DELETE CASCADE ON UPDATE CASCADE;

-- Os tipos do contrato (`STORED_INCIDENT_EVENT_KINDS`). O comentário tem texto; a conclusão tem a observação, fora a do
-- desfazer de uma triagem em massa (o sistema encerra o incidente que ficou só com o alerta que o abriu).
ALTER TABLE "IncidentEvent" ADD CONSTRAINT "IncidentEvent_values_check" CHECK (
    "kind" IN ('created', 'status', 'assigned', 'findings_added', 'findings_removed', 'comment', 'resolved', 'reopened')
    AND ("kind" <> 'comment' OR btrim(coalesce("note", '')) <> '')
    AND ("kind" <> 'resolved' OR btrim(coalesce("note", '')) <> '' OR "triageOpId" IS NOT NULL)
    AND ("findingCount" IS NULL OR "findingCount" >= 0)
    AND jsonb_typeof("changes") = 'array'
);

COMMIT;
