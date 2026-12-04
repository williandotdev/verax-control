-- Triagem mais certeira (03/12/2026): a severidade ajustada pelo desfecho do evento e o motivo de quem fecha o alerta.
--
-- - `Finding.baseSeverity` e `Finding.severityReasons`: a severidade da regra e os motivos, só quando o desfecho a ajustou
--   (o WAF barrou, o grupo de segurança rejeitou, login depois de muitas falhas...). `severity` continua sendo a que ordena,
--   filtra, conta nos casos (os gatilhos de sempre) e decide o aviso, agora já ajustada.
-- - `Finding.closeReason`, `TriageOperation.closeReason` e `TriageOperationItem.previousCloseReason`: o motivo do
--   fechamento (legítimo ou resolvido), de um alerta só ou em massa, e o que o desfazer devolve.
--
-- Só acrescenta: colunas que aceitam nulo, CHECKs e um gatilho. A imagem anterior do nó continua funcionando neste esquema (a volta de
-- versão não desfaz migrations): ela não conhece as colunas, grava a linha sem elas (nulas) e não as lê. Por isso o CHECK
-- do motivo confere só a lista, e não o status: a imagem anterior reabre um alerta fechado sem limpar o motivo, e a
-- gravação dela não pode falhar. Quem limpa o motivo ao reabrir é o código desta versão.
--
-- Os CHECKs entram como `NOT VALID`: as linhas que já existem têm as colunas nulas (passariam), e a validação leria as
-- tabelas inteiras com elas travadas. As linhas novas e as alteradas são conferidas desde já.
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

ALTER TABLE "Finding" ADD COLUMN "baseSeverity" "FindingSeverity";
ALTER TABLE "Finding" ADD COLUMN "severityReasons" JSONB;
ALTER TABLE "Finding" ADD COLUMN "closeReason" VARCHAR(24);

ALTER TABLE "TriageOperation" ADD COLUMN "closeReason" VARCHAR(24);
ALTER TABLE "TriageOperationItem" ADD COLUMN "previousCloseReason" VARCHAR(24);

-- Os mesmos tetos do contrato (`MAX_SEVERITY_REASONS` e o texto de 200), sobre o JSON como o banco o devolve.
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_severity_reasons_check" CHECK (
  "severityReasons" IS NULL
  OR (
    jsonb_typeof("severityReasons") = 'array'
    AND jsonb_array_length("severityReasons") <= 8
    AND octet_length("severityReasons"::text) <= 4096
  )
) NOT VALID;

-- A lista de `CLOSE_REASONS` (`@verax/shared`). Um valor novo entra aqui numa migration, antes do código que o grava.
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_close_reason_check" CHECK (
  "closeReason" IS NULL
  OR "closeReason" IN ('false_positive', 'expected', 'duplicate', 'true_positive', 'contained')
) NOT VALID;

ALTER TABLE "TriageOperation" ADD CONSTRAINT "TriageOperation_close_reason_check" CHECK (
  "closeReason" IS NULL
  OR (
    "closeReason" IN ('false_positive', 'expected', 'duplicate', 'true_positive', 'contained')
    AND "action" = 'status'
  )
) NOT VALID;

-- Alerta confirmado como ameaça volta à severidade da regra (decisão de 03/12/2026): ao entrar num incidente, se a da regra
-- é maior que a ajustada (o desfecho tinha rebaixado), a severidade do alerta volta a ela. Nunca abaixa. No banco, e não no
-- código, para valer em todo caminho que põe o alerta num incidente (promover, anexar, a triagem em massa, a imagem anterior
-- do nó). O gatilho é BEFORE: as contagens dos casos (gatilhos AFTER) e o resumo do incidente, lido depois, já veem a
-- severidade nova.
CREATE FUNCTION "finding_confirmed_severity"() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NEW."incidentId" IS NOT NULL AND OLD."incidentId" IS NULL AND NEW."baseSeverity" IS NOT NULL
    AND array_position(ARRAY['low', 'medium', 'high', 'critical'], NEW."baseSeverity"::text)
      > array_position(ARRAY['low', 'medium', 'high', 'critical'], NEW."severity"::text) THEN
    NEW."severity" := NEW."baseSeverity";
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER "finding_confirmed_severity"
  BEFORE UPDATE OF "incidentId" ON "Finding"
  FOR EACH ROW EXECUTE FUNCTION "finding_confirmed_severity"();

COMMIT;
