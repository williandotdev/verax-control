-- Inteligência compartilhada, fase 1 (aprovada pelo responsável em 04/12/2026): o nó guarda a lista assinada que a
-- sincronização com o plano de controle trouxe e o que o plano de controle pediu dele.
--
-- `ControlPlaneSync` (uma linha só, `id = node`):
--   - `sharedIntel` e `sharedIntelVersion`: a última lista aceita, como veio (o worker confere a assinatura ao gravar e a
--     cada leitura) e a versão dela (ULID);
--   - `sharedIntelEnabled`: a Verax ligou a inteligência compartilhada (falso até o plano de controle dizer; desligada,
--     a lista é apagada);
--   - `sharedIntelContribute`: o plano de controle pediu os indicadores dos incidentes confirmados e este nó contribui
--     (falso até ele pedir);
--   - `sharedIntelReported`: os valores que o plano de controle aceitou na última chamada (o que o nó mandou sozinho não
--     volta como "visto em outro cliente").
--
-- Só acrescenta: cinco colunas com padrão ou que aceitam nulo. A imagem anterior do nó não as lê nem grava; na volta de
-- versão, ficam paradas. Nenhum dado de cliente: a lista não diz de qual cliente veio cada indicador.
BEGIN;

-- AlterTable
ALTER TABLE "ControlPlaneSync" ADD COLUMN     "sharedIntel" JSONB,
ADD COLUMN     "sharedIntelContribute" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "sharedIntelEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "sharedIntelReported" TEXT[] DEFAULT ARRAY[]::TEXT[],
ADD COLUMN     "sharedIntelVersion" VARCHAR(26);

COMMIT;
