# Tabelas com altura fixa, rolagem por dentro e paginação (08/12/2026)

- **Por quê:** pedido do responsável: "As tabelas do Load balance coloca com scroll para não ficar uma rolagem infinita
  na página" e, para o sistema todo, "a tabela deve ter tamanho fixo encaixando no layout, ter scroll e paginação".
- **O que mudou (parte 1: o componente e o load balancer):**
  - **Quadro de tabela, um só:** a classe `table-frame` na base visual (`packages/ui-theme/theme.css`, a mesma do painel
    e do console): altura máxima `max(18rem, 100dvh − 14rem)` (encaixa na janela; no celular, ao menos 18rem), rolagem
    por dentro nos dois sentidos e cabeçalho fixo com fundo sólido e o fio de baixo. Na impressão, a tabela volta a
    crescer. No painel, o `TableFrame` (`components/data-table.tsx`) põe a classe numa região com o nome da tabela
    ("Tabela: …"), que recebe foco para rolar pelo teclado e volta ao topo ao trocar de página.
  - **Paginação padrão:** a `Pagination` de sempre ("1–25 de 134", "Página 1 de 6", anterior e próxima) ganhou o tamanho
    da página ("Por página": 10, 25, 50 ou 100) quando quem a usa sabe trocá-lo. `useClientPage`
    (`lib/use-client-page.ts`) corta a página no navegador para a lista pequena e limitada que a API já devolve inteira,
    e volta à primeira página quando o filtro muda.
  - **`DataTable`** (todas as tabelas de cadastro e listas paginadas na API: usuários, contas, exceções, recursos
    protegidos, agentes, ativos, postura, auditoria, correções, alertas sem dono, bloqueios, revisão de acessos, riscos)
    passa a usar o quadro, na tabela e nos cartões do celular.
  - **`ReportTable`** (as tabelas de relatório: load balancer e a aba Relatórios de Detecções): o quadro, a paginação no
    navegador (25 por página; 10, 25 ou 50; só aparece quando passa de 10 linhas) e o CSV com todas as linhas.
  - **Load balancer:** os principais IPs (até 50), as principais rotas, os erros 5xx por rota (até 50 cada) e os user
    agents (até 40) no quadro, paginados no navegador; trocar o período ou o balanceador volta à primeira página. As
    listas são limitadas pela API e a análise dos IPs usa o conjunto: sem paginação na API.
- **O que mudou (parte 2: o resto do painel e o console):**
  - **Painel, só o quadro** (a lista é pequena ou não pode ser cortada): as listas de Detecções (casos, alertas,
    incidentes, vulnerabilidades; ao lado do radar, a altura continua vindo do quadro da esquerda), a cobertura MITRE
    (14 táticas), o "Ver tabela" dos gráficos, a tabela do mapa de origens (mais baixa, 24rem) e a do radar, e as
    tabelas da conta AWS (fontes autorizadas, regiões, o que a descoberta não leu): as conferências da conexão apontam
    para a linha de uma fonte, que precisa estar na tela, e o salto rola o quadro até ela.
  - **Painel, paginação no navegador:** o catálogo da postura (até 50 checagens) e as revisões de acesso concluídas
    (até 20, 10 por página).
  - **Painel, paginação na API:** os riscos aceitos (Correções) passam de página em página; antes a tela pedia só os 50
    primeiros. A rota `GET /v1/risk-acceptances` sempre aceitou `page` e `pageSize` (desde #296): nenhum nó recusa.
  - **Tamanho da página na URL** (`por_pagina`, 10, 25, 50 ou 100; fora disso, o padrão da tela): agentes, ativos,
    postura, auditoria, correções, alertas sem dono e bloqueios. As rotas já aceitavam `pageSize` até 100.
  - **Console:** `TableFrame`, `Pagination` e `PagedTable` (`apps/console/src/components/table-frame.tsx`) e
    `useClientPage`, o mesmo desenho do painel, sobre a mesma classe `table-frame`. Clientes, versões (tabelas de preço e
    modelos de custo), versões e histórico dos textos legais, frota (versões promovidas, nós, rodadas), nós da rodada e
    usuários pedidos pela Verax: quadro e paginação no navegador (25 por página; a paginação some até 10 linhas). As
    listas vêm inteiras do plano de controle e são limitadas pelo tamanho da frota. Mudanças de estado do cliente,
    fontes de log cadastradas e o relatório da checagem de preços: só o quadro.
  - **Ficaram como estão (não crescem):** a matriz de riscos (5×5), a legenda da pizza, a tabela só para leitor de tela
    da nota no tempo e, no console, o DRE, a cotação, o custo por porte, a saída de rede da instalação e o aditivo.
  - **Fora a pedido:** o relatório executivo, a visão de resposta a incidentes dos Relatórios (vai sair) e a tela Casos
    de uso (outro trabalho em andamento nela); a Casos de uso recebe o quadro só pela `DataTable` compartilhada, sem
    mudança no arquivo dela.
- **Arquivos:** `packages/ui-theme/theme.css`, `apps/web/src/components/data-table.tsx`,
  `apps/web/src/lib/use-client-page.ts`, `apps/web/src/features/reports/report-table.tsx`,
  `apps/web/src/features/alb-reports/alb-reports-view.tsx`; na parte 2, as telas citadas do painel
  (`components/charts/chart-table.tsx`, `components/security/{world-map,detection-radar}.tsx`,
  `features/detections/detection-list.tsx`, `features/detection-coverage/mitre-coverage.tsx`,
  `features/admin/aws-ui.tsx`, `pages/{posture,access-review,remediation,agents,assets,audit,unowned-alerts,waf-blocks}-page.tsx`)
  e do console (`components/table-frame.tsx`, `lib/use-client-page.ts` e as telas), com os testes.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança (nenhuma rota nova nem parâmetro novo:
  as listas grandes já eram paginadas na API, e as que vêm inteiras são limitadas e alimentam contas da tela, como a
  análise dos IPs e a matriz de riscos).
- **Testes:** unidade do quadro, do tamanho da página e da paginação no navegador (`components.test.tsx`) e da tabela
  dos principais IPs (páginas, tamanho e volta à primeira ao trocar o balanceador); e2e do load balancer e das telas com
  `DataTable`. Na parte 2: `pageSizeFrom` (`use-client-page.test.ts`), auditoria (`por_pagina` na URL pede a página
  certa e trocar o tamanho volta à primeira), riscos aceitos (a troca do tamanho vai à API), quadro das tabelas da conta
  AWS e, no console, a lista de clientes (páginas, tamanho e a lista curta sem paginação); e2e das telas tocadas (o de
  Detecções mede agora a célula do cabeçalho, que é o que fica preso ao rolar).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
  (só CSS e componente; sem `style` na linha)
- **Teste manual:** no `dev:mock`, Detecções › Balanceador: a tabela dos principais IPs rola por dentro com o cabeçalho
  fixo, "Próxima página" traz os demais e "Por página" troca o tamanho; numa tela de cadastro (Usuários), a tabela fica
  no quadro. Na parte 2: Auditoria com "Por página" 50 (a URL ganha `por_pagina=50`), Correções › riscos aceitos
  passando de página, Postura › catálogo paginado; no console, Clientes com mais de 25 linhas.
- **Riscos e pendências:** o tamanho da página ainda não foi ligado nas telas de cadastro (usuários, clientes, contas,
  exceções, recursos protegidos), nas exceções amplas e nas listas de Detecções, que seguem com o tamanho fixo de cada
  uma; a lista de fontes de log da conta AWS (até 2.000) vem inteira dentro do onboarding e fica só com a rolagem.
