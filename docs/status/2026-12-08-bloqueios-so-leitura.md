# Tela Bloqueios só com a leitura das listas do WAF (08/12/2026)

- **Por quê:** o responsável pediu para simplificar a tela Bloqueios: "seria apenas ler listas de bloqueios já
  existentes dentro do WAF". O bloqueio com aprovação da Verax ocupava metade da tela, mesmo desligado no servidor.
- **O que mudou:**
  - a tela Bloqueios mostra só os valores das listas de bloqueio que já existem no WAF do cliente (as listas usadas por
    regra Block, na lista agora), por conta, Web ACL/regra e lista, com a origem e "na lista desde";
  - saíram da tela as seções "Bloqueios aprovados na Verax" e "Como ligar o bloqueio com aprovação" (pilha
    `verax-control-blocker`, regra para colar, interruptor do cliente, "Desfazer" e "Desfazer tudo"), a coluna
    "Requisições barradas" (sempre vazia por ora), os filtros Uso, Tipo, Origem e Situação e o quadro "Listas e regras
    lidas";
  - ficaram o aviso por conta (pilha anterior ao modelo 5, leitura que falhou, conta ainda não lida), a busca pelo
    começo do IP ou da impressão digital, um filtro novo por lista (com a quantidade de valores; a conta e a região entram
    no nome quando há mais de uma conta ou nomes repetidos) e uma linha com a hora da última leitura de cada conta;
  - API: `GET /v1/waf-blocks` aceita `listId` (uma lista só, pelo escopo do cliente) e `GET /v1/waf-blocks/overview` diz
    a conta de cada lista (`accountId`, opcional no contrato). O nó de antes recusa o `listId` com 400: a tela diz que o
    filtro chega com a próxima versão, sem erro;
  - o botão "Bloquear IP" continua só com o recurso ligado no servidor (`available` da prévia exige `WAF_BLOCKING`).
    Saíram dele as referências à seção removida ("Ver em Bloqueios", "Dá para desfazer em Bloqueios", "em Bloqueios,
    Como ligar"). As dicas em volta dele nas origens suspeitas e no detalhe do endereço do balanceador ("O bloqueio no
    WAF é por endereço...", "O bloqueio no WAF sai de um alerta do balanceador...") apareciam sempre; agora só com o
    recurso ligado (`nodeEnabled` de `GET /v1/waf-blocks/settings`). Sem nada a mostrar, o quadro "Ações" do detalhe do
    endereço não aparece vazio;
  - o backend do bloqueio com aprovação (rotas, tabelas, tarefa `waf-block` do worker) não mudou.
- **Arquivos:**
  - `apps/web/src/pages/waf-blocks-page.tsx` e `waf-blocks-page.test.tsx` (novo);
  - `apps/web/src/features/waf-blocks/` (`verax-blocks-section.tsx` removido; `waf-blocking-api.ts`,
    `waf-block-button.tsx`, `labels.ts`);
  - `apps/web/src/features/detections/suspect-origins.tsx` e o teste;
  - `apps/web/src/features/alb-reports/address-detail-sheet.tsx` e `alb-reports-view.test.tsx`;
  - `apps/web/src/mocks/waf-blocks-handlers.ts` (o filtro por lista; saíram as rotas que só a seção usava);
  - `apps/web/e2e/bloqueios.mock.spec.ts` e `bloqueio-aprovacao.mock.spec.ts`;
  - `packages/shared/src/waf-blocks.ts`, `apps/api/src/waf-blocks/waf-blocks.service.ts`,
    `apps/api/test/waf-blocks.test.ts`;
  - `docs/ARQUITETURA.md` ("Bloqueios do WAF").
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **Permissão AWS:** nenhuma nova (a leitura é a do modelo 5,
  `wafv2:GetWebACL` e `wafv2:GetIPSet`).
- **Testes:**
  - vitest da web: a tela nova (3), as origens suspeitas e os relatórios do balanceador (com o recurso ligado e
    desligado), o detalhe do alerta, o layout e a demonstração: todos passando;
  - Playwright no modo mock: `bloqueios`, `bloqueio-aprovacao` e `alb-relatorios` (15 de 15);
  - typecheck (shared, api, web), eslint e prettier nos arquivos mudados, sem erro;
  - o teste da API com banco (`waf-blocks.test.ts`: o filtro por lista, o id inválido e o id de uma lista de outro
    cliente) roda no CI do PR.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ (os com banco no CI) · lint ✔ · tipos ✔ · dependências ✔ ·
  regras de segurança ✔ (o filtro por lista passa pelo `prisma.scoped()`; o teste negativo confere o cliente B com o id
  da lista do A).
- **Teste manual:** abrir Bloqueios num cliente com WAF lido: só as listas de bloqueio, o filtro "Lista" e a busca; num
  cliente com a pilha antiga, o aviso. No detalhe de um alerta, nas origens suspeitas e no detalhe do endereço, nada do
  "Bloquear IP" com o servidor desligado.
- **Riscos e pendências:**
  - se um dia o `WAF_BLOCKING` for ligado num nó, o botão aparece, mas o painel não tem mais onde ligar o interruptor do
    cliente, ver a regra para colar nem desfazer (as entradas saem sozinhas no prazo; "Desfazer tudo" só pela API).
    Religar o fluxo pede uma tela própria;
  - a demonstração (`dev:mock`) continua com o recurso ligado na Alfa, então o "Bloquear IP" aparece nela;
  - as listas de liberação, desafio e contagem e os valores que saíram das listas continuam na API (`usage`, `state`),
    mas a tela não os mostra.
