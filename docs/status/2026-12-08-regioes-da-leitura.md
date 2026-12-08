# Aba "Regiões": tirar e devolver uma região inteira da leitura ⚠️ banco (migration) (08/12/2026)

- **Por quê:** pedido do responsável: "Adicione um novo menu Regiões para que eu possa remover/adicionar da leitura
  regiões inteiras."
- **O que mudou:** a conta AWS conectada ganhou a aba "Regiões (N)", entre "Fora da leitura" e "Ataques web": cada
  região com a situação (lida ou fora da leitura, desde quando), as fontes e as lidas. Quem pode mudar a conta
  (`cloud_accounts:write`) tira a região com uma confirmação que diz o que deixa de ser lido (as fontes pelo nome, a
  trilha de todas as regiões guardada nela, os balanceadores que não voltam sozinhos) e a devolve com um clique; quem só
  lê vê a lista. Com a região fora, as fontes dela saem de "Fontes lidas" e aparecem em "Fora da leitura" com o motivo
  "região fora da leitura" (com o link para a aba), sem o "Ler"; a descoberta, a sondagem, a conferência da conexão, o
  inventário, a postura, os achados do Security Hub e a trilha de todas as regiões lida pelo Wazuh deixam de chamar ou
  ler a AWS nela. Ao devolver, as fontes que saíram com a região voltam a partir do dia da volta, sem histórico, e uma
  descoberta é pedida. Desenho em `docs/ARQUITETURA.md`, "Regiões fora da leitura".
- **API:** `GET /v1/cloud-accounts/:id/aws/regions` (`cloud_accounts:read`), `POST …/aws/regions/:region/exclude` e
  `POST …/aws/regions/:region/include` (`cloud_accounts:write`), auditadas como `cloud_account.aws_region_excluded` e
  `cloud_account.aws_region_included` (antes e depois, com as fontes que saíram ou voltaram). Sem permissão nova e sem
  campo novo na resposta do onboarding: o painel de antes continua lendo o nó novo, e o painel novo esconde a aba num nó
  de antes (404).
- **Filtro num ponto só:** `apps/api/src/aws/onboarding/region-exclusions.ts` (`readRegionsOf`, `homeRegionOf`,
  `excludedRegionsOf`), usado pela descoberta, pela conferência, pelo inventário e pela postura, pelos achados, pela
  leitura do Wazuh, pelos logs do ALB e pelo medidor de volume; o que lê por fonte para porque a fonte sai da leitura.
- **Arquivos:** `packages/shared/src/aws-regions.ts`; `apps/api/src/cloud-accounts/aws-regions.{controller,service}.ts`,
  `apps/api/src/aws/onboarding/region-exclusions.ts` e os jobs citados; `apps/web/src/features/admin/aws-regions.tsx`,
  `aws-onboarding-section.tsx`, `aws-sources.ts`, `aws-source-groups.tsx`, `aws-log-groups.tsx`, `aws-source-parts.tsx`;
  o mock da demonstração (`apps/web/src/mocks/aws-onboarding.ts`).
- **Dependências novas:** nenhuma. **Migration:** `20261210090000_aws_region_exclusions` (só acrescenta a tabela
  `AwsRegionExclusion`, com o CHECK da região, uma linha por conta e região, e as chaves estrangeiras do cliente e da
  conta; apagar a conta apaga as exclusões dela).
- **Testes:** `packages/shared` (unidade, 984 ✔, com `aws-regions.test.ts`); tela (`aws-regions.test.tsx`, 6 ✔) e as
  telas mexidas (`features/admin`, `pages/admin`, `web-attacks`, `audit`, `mocks`: 399 ✔); unidade da API (3486 ✔, com
  `wazuh-sources.test.ts`: a região de fora sai da trilha de todas as regiões e do profile); tipos (shared, API e web),
  ESLint e Prettier nos arquivos mudados. A lista de abas do e2e da demonstração ganhou `regioes`. Os testes de banco
  (`test/aws-regions.test.ts`: lista, tirar, devolver, recusa da autorização e do "Tentar de novo", conta desativada,
  validação, papéis e isolamento entre clientes; `test/aws-discovery.test.ts`: a descoberta não chama a AWS na região
  de fora) rodam só no CI (sem Docker local).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ (os de banco no CI) · lint ✔ · tipos ✔ · dependências n/a ·
  regras de segurança ✔ (escopo do cliente, permissões de sempre, auditoria, nenhuma chamada nova à AWS)
- **Teste manual:** numa conta AWS conectada, abrir "Regiões", tirar uma região com fontes lidas e conferir a
  confirmação, "Fontes lidas" e "Fora da leitura" (motivo e sem "Ler") e a trilha de auditoria; devolver e conferir que
  as fontes voltam (a partir de hoje) e que a descoberta roda. Com um usuário de leitura, conferir que não há botões.
- **Riscos e pendências:**
  - Nenhuma permissão nova da AWS: tirar uma região só reduz chamadas.
  - A tarefa dos bloqueios do WAF (módulo da tela Bloqueios, em outro PR) ainda lista as regiões pelo cadastro e pela
    descoberta; fica para quem mexe nela usar `readRegionsOf`.
  - Os buckets do cadastro (`origin = legacy`) não têm região e continuam lidos em todas; a estimativa e o log do ALB,
    pedidos à mão num balanceador, também não passam pela lista.
  - Com todas as regiões do cadastro fora, a entrada no papel usa `us-east-1` (a região de partida da AWS).
  - O balanceador que saiu com a região não volta sozinho (pede a ciência da estimativa de volume): volta pelo "Ler".
