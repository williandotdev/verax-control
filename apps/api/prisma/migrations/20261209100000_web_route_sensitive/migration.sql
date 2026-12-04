-- Rota declarada do tipo `sensitive` (abuso de API pelos logs do ALB, 04/12/2026): a rota de dinheiro ou de gestão do
-- cliente (saldo, saque, conciliação, estorno, relatórios), cujo acesso fora do padrão vira o alerta 990412. Só alarga o
-- CHECK de `WebRoute.kind`; nenhuma coluna, tabela ou índice muda.
--
-- A imagem anterior do nó continua funcionando neste esquema (a volta de versão não desfaz migrations): ela nunca grava
-- `sensitive`, e o motor dela deixa de fora a rota que não conhece (`loadSourceConfig` lê cada rota com `safeParse`). Só a
-- lista de rotas daquele balanceador, na API de antes, recusaria uma rota `sensitive` já cadastrada: remova-a antes de
-- voltar de versão.
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

ALTER TABLE "WebRoute" DROP CONSTRAINT "WebRoute_values_check";

-- O formato de `weblogs/routes.ts`: minúsculas, até 8 segmentos, `*` só no lugar de um segmento inteiro.
ALTER TABLE "WebRoute" ADD CONSTRAINT "WebRoute_values_check" CHECK (
  ("host" IS NULL OR "host" ~ '^[a-z0-9._~-]{1,253}$')
  AND "method" IN ('ANY', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE')
  AND ("path" = '/' OR "path" ~ '^(/([a-z0-9._~-]+|[*])){1,8}$')
  AND "kind" IN ('login', 'mfa', 'reset', 'signup', 'api_token', 'ignore', 'sensitive')
  AND COALESCE(cardinality("failureCodes"), 0) <= 20
  AND COALESCE(cardinality("successCodes"), 0) <= 20
  AND 100 <= ALL (COALESCE("failureCodes", '{}')) AND 599 >= ALL (COALESCE("failureCodes", '{}'))
  AND 100 <= ALL (COALESCE("successCodes", '{}')) AND 599 >= ALL (COALESCE("successCodes", '{}'))
  AND "multiplier" >= 0.5 AND "multiplier" <= 10
);

COMMIT;
