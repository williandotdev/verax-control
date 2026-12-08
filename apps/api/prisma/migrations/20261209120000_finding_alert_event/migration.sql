-- O evento do alerta guardado com o achado (04/12/2026, regra do responsável: a Verax nunca guarda nem faz backup do log
-- bruto do cliente; só alerta, incidente, risco e a evidência mínima que explica o alerta). Na chegada, o sync grava em
-- `Finding.alertEvent` o evento do alerta enxuto e mascarado (`apps/api/src/alerts/alert-event.ts`): a regra, o agente, o
-- decoder, a origem e os campos decodificados mais rasos, com texto e listas cortados, nome de segredo sem valor e URLs
-- mascaradas; nunca o `full_log` nem o `previous_output`. O detalhe do achado passa a mostrar este evento sem consultar o
-- indexer, que vira só a fila de passagem da sincronização (7 dias, `infra/wazuh/scripts/configure-indexer.sh`).
--
-- Só acrescenta: uma coluna que aceita nulo e um CHECK. A imagem anterior do nó continua funcionando neste esquema (a volta
-- de versão não desfaz migrations): ela não conhece a coluna, grava a linha sem ela (nula) e não a lê. Os achados que já
-- existem ficam com ela nula; o detalhe deles busca o evento no indexer, como antes, enquanto o índice o tiver.
--
-- O CHECK entra como `NOT VALID`: as linhas que já existem têm a coluna nula (passariam), e a validação leria a tabela
-- inteira com ela travada. As linhas novas e as alteradas são conferidas desde já. O teto é o de `MAX_ALERT_EVENT_BYTES`,
-- sobre o JSON como o banco o devolve.
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

ALTER TABLE "Finding" ADD COLUMN "alertEvent" JSONB;

ALTER TABLE "Finding" ADD CONSTRAINT "Finding_alertEvent_check" CHECK (
  "alertEvent" IS NULL OR (jsonb_typeof("alertEvent") = 'object' AND octet_length("alertEvent"::text) <= 8192)
) NOT VALID;

COMMIT;
