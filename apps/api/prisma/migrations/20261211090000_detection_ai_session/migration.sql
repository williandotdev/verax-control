-- A conversa com a IA na tela "Casos de uso" (09/12/2026, docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso"): o
-- worker guarda o token curto que o plano de controle manda na sincronização (capacidade `detection_ai`), e a API o usa
-- para conversar em nome do cliente. A chave da Anthropic nunca chega ao nó.
--
-- Só acrescenta uma coluna nula na linha única da sincronização. A imagem anterior do nó continua funcionando neste
-- esquema (a volta de versão não desfaz migrations): ela não lê nem grava a coluna nova.
--
-- Numa transação só (BEGIN e COMMIT): o `prisma migrate deploy` não abre uma por arquivo. As migrations rodam com a API
-- e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- AlterTable
ALTER TABLE "ControlPlaneSync" ADD COLUMN "detectionAi" JSONB;

COMMIT;
