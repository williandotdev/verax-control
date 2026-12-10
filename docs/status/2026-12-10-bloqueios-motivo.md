# ⚠️ Bloqueios: lugar, operadora e motivo de cada IP bloqueado (10/12/2026)

- **Por quê:** a tela Bloqueios mostrava só o valor e a lista. Quem olha quer saber de onde vem o IP, de quem é a rede e
  por que está bloqueado.
- **O que mudou na tela (continua só leitura):** as colunas IP, Local (cidade e estado, com o país embaixo), Operadora
  (com o AS e o tipo de rede), Motivo e "Na lista desde". O motivo tem três partes: a lista do WAF e a origem dela; o
  último alerta da Verax com o IP (regra e data, com link); e as requisições barradas em 7 dias pelo log do WAF, com as
  regras que mais barraram. Sem log do WAF lido, o motivo fica com as duas primeiras partes. Com alguma cidade na
  página, o crédito "IP Geolocation by DB-IP" com o link (CC BY 4.0).
- **De onde vem cada coisa:** o país do `user-country`; a cidade e o estado da DB-IP Lite (a PR anterior; com país
  divergente, vence o `user-country` e a cidade some); a operadora e o tipo de rede da reputação (`origin-asn`,
  `network-type.ts`). Tudo em memória no nó: nenhum IP sai dele.
- **A contagem das barradas:** a tarefa `waf-insights` faz uma terceira consulta por janela, de texto fixo
  (`stats count(*) by clientIp, terminatingRuleId`, só `BLOCK`), e o nó guarda só as linhas dos IPs e faixas das
  listas de bloqueio, somadas por dia, valor e regra (`WafBlockedCount`, 8 dias). Nada do cliente no texto da consulta,
  nenhuma linha de log guardada.
- **Custo (na conta do cliente):** uma varredura a mais do log do WAF por dia, só com IP em lista de bloqueio: com
  20 GB/dia, uns US$ 0,10 por dia (US$ 3 por mês). Para quando a fonte já varreu um terço do teto de 400 GB do dia; o
  volume entra no medidor "analisado". Depois disso, o total do período aparece como "Pelo menos".
- **Memória:** API, a tabela de cidades (36 MB de arrays) e a de países (4,8 MB) na primeira página com endereço; RSS
  de uns 40 MB depois de assentar, até 81 MB no pico da carga (medido no executor de testes). Worker: 0,1 a 3,8 MB por
  execução (1.000 a 50.000 valores nas listas), soltos no fim.
- **Isolamento:** o alerta e a contagem só do cliente da sessão (`tenantId` em toda consulta), com teste de banco.
- **⚠️ Banco:** migration `20261212090000_waf_blocked_counts`, só acrescenta (tabela `WafBlockedCount`, coluna
  `AnalyzedUsageDay.countedWindows`, índice parcial em `Finding`). O `node.conf` não muda.
- **Compatibilidade:** os campos novos são opcionais; o painel novo num nó de antes mostra só a lista. A aba aberta do
  painel de antes num nó novo precisa ser recarregada.
- **Arquivos:** `packages/shared/src/waf-blocks.ts`; `apps/api/prisma/schema.prisma` e a migration;
  `apps/api/src/waf-blocks/block-motive.ts`, `waf-blocks.service.ts`; `apps/api/src/waf-insights/blocked-counts.ts`,
  `queries.ts`, `rows.ts`, `analyzed-usage.ts`, `waf-insights-job.ts`; `apps/api/src/common/prisma/tenant-scope.ts`;
  `apps/web/src/features/waf-blocks/block-motive.tsx`, `pages/waf-blocks-page.tsx`, `features/findings/ip-network-labels.ts`,
  `mocks/waf-blocks-handlers.ts`; `docs/ARQUITETURA.md`.
- **Dependências novas:** nenhuma.
- **Testes:** `waf-insights.test.ts` (a contagem, o texto das consultas sem IP nem nome do grupo, o teto, a falha da
  consulta das barradas, sem contar duas vezes), `waf-blocks.test.ts` (o motivo na tela, só do cliente da sessão, e sem
  log do WAF), `waf-blocks-page.test.tsx` (as colunas, o crédito e o nó de antes) e `bloqueios.mock.spec.ts` (o motivo,
  os links, 360 px e acessibilidade).
- **Definição de pronto:** testes ✔ (os de banco no CI) · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** nenhum em nó real.
- **Riscos e pendências:** chega ao cliente com a próxima versão do nó. Na primeira semana depois dela, as barradas
  aparecem como "Pelo menos" (os dias de antes não foram contados). Num nó `lean`, a API tem 320 MB de limite.
