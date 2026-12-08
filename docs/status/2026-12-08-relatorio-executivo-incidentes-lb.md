# Relatório executivo com Alertas, Resposta a incidentes e o load balancer em gráficos; MITRE vira faixa de Detecções (08/12/2026)

- **Por quê:** pedidos do responsável: "O menu Resposta a incidentes na realidade é apenas um relatório: tire ele de
  Detecções e coloque compondo o relatório executivo"; os dados do load balancer "devem aparecer no relatório executivo
  em formatos de gráficos. O relatório precisa aparecer os top 10"; a aba Resumo de Detecções migra para o relatório
  executivo; e o MITRE ATT&CK sai das abas e vira a terceira faixa de Detecções (1 Mapa, 2 Radar, 3 MITRE).
- **O que mudou:**
  - **Detecções:** as abas ficam Lista, Regras, Entidades (e Balanceador, quando os logs do ALB estão ligados). Resumo,
    MITRE ATT&CK e Resposta a incidentes saíram; o endereço antigo (`?analise=resumo`, `mitre`, `resposta`, e os de
    `/relatorios`) cai na lista, sem erro. O MITRE é a terceira faixa da tela, no período do filtro da lista,
    recolhível como o mapa e o radar (recolhida, "N de 14 táticas com alertas · mais vista: X"); a escolha fica no
    navegador, por pessoa. O clique numa tática filtra a lista e rola até ela. Com o radar ao lado da lista, a faixa vem
    depois dos dois; empilhada, entre o radar e a lista (a ordem do teclado é a da tela). O tour aponta para a faixa.
  - **Relatório executivo, Alertas** (o que era o Resumo, sem repetir o que já estava lá): em "Resumo em números", os
    alertas por dia (por severidade), por status e as 10 fontes com mais alertas; no PDF, a página "Alertas" (colunas
    por dia e severidade, por status, por fonte). Pelas rotas de sempre (`/v1/reports/summary` com `from`/`to` da janela).
  - **Relatório executivo, Resposta a incidentes** (o antigo "Incidentes" da tela): por severidade, abertos e
    resolvidos no período com o tempo médio até resolver; os responsáveis com mais incidentes (em aberto hoje e
    resolvidos no período); a tabela dos incidentes abertos no período ganhou "Resolvido em". No PDF, a página
    "Resposta a incidentes" com os dois gráficos. Pela rota de sempre (`/v1/reports/incidents` com `from`/`to`).
  - **Relatório executivo, Load balancer:** só gráficos, sem tabela. Na tela: os números do período e os top 10 em
    barras (endereços com mais requisições, com a parte barrada pelo WAF; os fora do padrão, com o motivo; as rotas mais
    pedidas; as rotas mais barradas pelo WAF). No PDF: a página dos endereços (gráfico e cartões), a dos fora do padrão
    e a das rotas. A rota `/v1/reports/executive/alb` passa a mandar `routes` e `blockedRoutes` (até 10 cada), lidas do
    mesmo agregado por rota da aba Balanceador.
  - **Demonstração:** o resumo e os incidentes pedidos com a janela do relatório executivo usam os mesmos números dele
    (antes, a tela mostrava 1.217 alertas no relatório e 172 no resumo do mesmo mês).
- **Arquivos:** `apps/web/src/features/executive-report/` (novos: `period-reports.ts`, `alerts-*.tsx`,
  `response-*.tsx`, `bar-list.tsx`, `document-charts.tsx`; refeitos: `alb-section.tsx`, `alb-pages.tsx`),
  `apps/web/src/pages/executive-report-page.tsx`, `apps/web/src/pages/detections-page.tsx`,
  `apps/web/src/features/detections/` (`mitre-band.tsx`, `url-state.ts`, `legacy-url.ts`, `strip-preference.ts`),
  `apps/web/src/features/tour/steps.ts`, `apps/web/src/features/reports/report-views.tsx`, os mocks,
  `packages/shared/src/executive-alb.ts` e `web-addresses.ts`, `apps/api/src/weblogs/` (`address-store.ts`,
  `address-report.service.ts`), `docs/ARQUITETURA.md` e os testes.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Compatibilidade com o nó de antes:** o resumo e os incidentes usam rotas que existem em todo nó; com erro (404,
  400), a parte some e o resto do relatório segue. `routes` e `blockedRoutes` são opcionais no contrato: o nó de antes
  não as manda, e as rotas ficam fora da tela e do PDF.
- **Testes:** `tsc` (shared, api, web), eslint e prettier nos arquivos mudados; vitest do web (unidade das seções novas,
  das páginas do PDF, da faixa do MITRE, das URLs antigas e do tour) e do shared (`executive-alb`, com o nó de antes sem
  rotas); e2e do relatório executivo (seções novas na tela, páginas no PDF, sem tabela no load balancer) e de Detecções
  (ordem dos títulos, foco do teclado, tour, MITRE, regras). O teste da API das rotas (`web-addresses.test.ts`) roda só
  no CI (banco).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
  (só contagens, sem linha de log; no PDF, SVG com classes, sem `style` na linha)
- **Teste manual:** no `dev:mock`, Detecções: as abas são Lista, Regras, Entidades e Balanceador; a faixa "MITRE ATT&CK"
  recolhe e abre (e fica como deixada ao recarregar), e o clique numa tática filtra a lista; `?analise=resumo` cai na
  lista. Relatório executivo (mensal): em "Resumo em números", os gráficos de alertas; "Resposta a incidentes" com os
  gráficos e a coluna "Resolvido em"; "Load balancer" só com barras; "Exportar PDF": as páginas Alertas, Resposta a
  incidentes e as três do load balancer.
- **Riscos e pendências:**
  - "Em aberto hoje" por responsável é a situação de agora, não a do fim do período (a rota de incidentes não guarda o
    histórico de atribuição).
  - As rotas do load balancer só aparecem depois que o nó for atualizado.
  - Com o radar ao lado da lista, a faixa do MITRE fica abaixo dos dois (a ordem do teclado acompanha a da tela); se o
    responsável preferir logo abaixo do radar, é uma troca de lugar.
  - Os links antigos para `/relatorios` com Resumo ou Resposta a incidentes caem na lista de Detecções, não no relatório
    executivo (o período deles não é o do relatório).
