-- O mapa de origens diz quais são as suspeitas (04/12/2026): a lista por origem de cada país, e a falha de login contada à
-- parte, para "suspeita" querer dizer ataque.
--
-- 1. `WebTrafficSlot` e `WebTrafficHour` ganham `loginFailures`. Desde esta versão, `flagged` é só a sonda a caminho sensível
--    e a ferramenta de ataque; o que já está gravado continua com a falha de login dentro de `flagged` (até sair, em 35 dias).
-- 2. `WebSuspectOrigin`: por balanceador, hora, país e origem (o IPv4 ou o /64 do IPv6), as contagens de quem sondou, usou
--    ferramenta ou falhou no login, a primeira e a última vez e até 5 rotas mascaradas. Só o agregado: nenhuma linha de log.
--    A tarefa `web-logs` deixa só as maiores de cada país em cada hora (por ataques e por falhas de login); o expurgo tira o
--    que passou de 35 dias. `ambiguous` conta as linhas em que não dá para saber se o WAF barrou (`weblogs/alb/alb-line.ts`).
--    Cada linha tem um motivo só: `attacks + loginFailures` nunca passa de `lines`.
--
-- Só acrescenta: duas colunas com valor padrão e uma tabela nova. A imagem anterior do nó continua funcionando neste esquema
-- (a volta de versão não desfaz migrations):
--   - nenhuma coluna, enum ou CHECK que ela usa muda; as colunas novas têm padrão 0, e o INSERT dela, sem elas, passa;
--   - as chaves estrangeiras novas são em cascata: ela apaga fonte, conta e cliente sem conhecer a tabela nova, e o que é
--     deles sai junto;
--   - ela não grava na tabela nova, e o expurgo dela não a limpa: o que houver fica parado até a volta da versão.
--
-- A chave composta leva o cliente e não se propaga na troca dele (`ON UPDATE RESTRICT`).
--
-- Numa transação só (BEGIN e COMMIT). As migrations rodam com a API e o worker parados (`infra/node/bin/start.sh`).
BEGIN;

-- AlterTable
ALTER TABLE "WebTrafficSlot" ADD COLUMN "loginFailures" BIGINT NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "WebTrafficHour" ADD COLUMN "loginFailures" BIGINT NOT NULL DEFAULT 0;

-- CreateTable
CREATE TABLE "WebSuspectOrigin" (
    "tenantId" UUID NOT NULL,
    "sourceId" UUID NOT NULL,
    "hourStart" TIMESTAMPTZ(3) NOT NULL,
    "country" CHAR(2) NOT NULL,
    "origin" VARCHAR(49) NOT NULL,
    "lines" INTEGER NOT NULL,
    "attacks" INTEGER NOT NULL,
    "probes" INTEGER NOT NULL,
    "tools" INTEGER NOT NULL,
    "loginFailures" INTEGER NOT NULL,
    "blocked" INTEGER NOT NULL,
    "ambiguous" INTEGER NOT NULL,
    "firstSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "lastSeenAt" TIMESTAMPTZ(3) NOT NULL,
    "routes" JSONB NOT NULL,
    "toolNames" JSONB NOT NULL,

    CONSTRAINT "WebSuspectOrigin_pkey" PRIMARY KEY ("tenantId","sourceId","hourStart","country","origin")
);

-- CreateIndex
CREATE INDEX "WebSuspectOrigin_tenantId_hourStart_idx" ON "WebSuspectOrigin"("tenantId", "hourStart");

-- AddForeignKey
ALTER TABLE "WebSuspectOrigin" ADD CONSTRAINT "WebSuspectOrigin_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "WebSuspectOrigin" ADD CONSTRAINT "WebSuspectOrigin_sourceId_tenantId_fkey" FOREIGN KEY ("sourceId", "tenantId") REFERENCES "AwsSource"("id", "tenantId") ON DELETE CASCADE ON UPDATE RESTRICT;


-- Daqui para baixo, o que o Prisma não declara (e não compara: o `migrate diff` com o schema sai vazio).

ALTER TABLE "WebTrafficSlot" ADD CONSTRAINT "WebTrafficSlot_login_failures_check" CHECK ("loginFailures" >= 0);
ALTER TABLE "WebTrafficHour" ADD CONSTRAINT "WebTrafficHour_login_failures_check" CHECK ("loginFailures" >= 0);

-- A origem é a chave do motor (`weblogs/ip.ts`, `clientKeyOf`): o IPv4 em decimal ou o /64 do IPv6 em hexadecimal minúsculo.
-- As rotas são as mascaradas (`weblogs/path.ts`), no máximo 5, de até 200 caracteres ASCII; as ferramentas, no máximo 3 nomes da
-- lista do produto. Cada linha contada tem um motivo (ataque ou falha de login) e, quanto ao WAF, é barrada, sem como saber
-- (a linha ambígua) ou nenhuma das duas. As somas em 64 bits: perto do teto do inteiro, a soma não estoura dentro do CHECK.
ALTER TABLE "WebSuspectOrigin" ADD CONSTRAINT "WebSuspectOrigin_values_check" CHECK (
  "country" ~ '^[A-Z]{2}$'
  AND mod(extract(epoch FROM "hourStart"), 3600) = 0
  AND ("origin" ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' OR "origin" ~ '^[0-9a-f:]{2,45}/64$')
  AND "lines" >= 1 AND "attacks" >= 0 AND "probes" >= 0 AND "tools" >= 0 AND "loginFailures" >= 0
  AND "blocked" >= 0 AND "ambiguous" >= 0
  AND "blocked"::bigint + "ambiguous" <= "lines" AND "attacks"::bigint + "loginFailures" <= "lines"
  AND "probes" <= "attacks" AND "tools" <= "attacks"
  AND "firstSeenAt" <= "lastSeenAt"
  AND jsonb_typeof("routes") = 'array' AND jsonb_array_length("routes") <= 5 AND octet_length("routes"::text) <= 4096
  AND jsonb_typeof("toolNames") = 'array' AND jsonb_array_length("toolNames") <= 3
  AND octet_length("toolNames"::text) <= 128
);

COMMIT;
