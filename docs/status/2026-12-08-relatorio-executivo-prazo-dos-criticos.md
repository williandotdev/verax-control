# Relatório executivo: prazo dos críticos (08/12/2026)

- **Por quê:** o relatório executivo (#297) saiu sem as seções que dependiam de outras entregas. O prazo de orientação do
  incidente crítico (#298) entrou na `main` com a rota do período para o relatório.
- **O que mudou:**
  - Seção **Prazo dos críticos** na tela e uma página no PDF (navy): os incidentes cujo relógio de 4 horas úteis começou
    no período, quantos tiveram a orientação no prazo, fora dele e o tempo médio em horas úteis. Vem de
    `GET /v1/incidents/guidance-summary?from=&to=` com a janela do relatório. Sem crítico no período, a tela diz isso e o
    PDF não leva a página; com o nó de antes (404), a seção não aparece.
  - O "Exportar PDF" espera as rotas das outras seções responderem (ou faltarem): o PDF sai com todas as páginas.
  - Base para as próximas seções: as peças do PDF em `document-parts.tsx`, a seção da tela em `report-section.tsx` e as
    páginas extras em ordem fixa (`EXTRA_PAGE_ORDER` em `executive-document.tsx`). As unidades da duração ("1 h 30 min")
    ficam menores no cartão para caber.
- **Arquivos:** `apps/web/src/features/executive-report/` (`critical-guidance*.ts(x)`, `document-parts.tsx`,
  `report-section.tsx`, `executive-document.tsx`), `apps/web/src/pages/executive-report-page.tsx` e
  `apps/web/e2e/relatorio-executivo.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **Variável de ambiente:** nenhuma.
- **Testes:** `critical-guidance.test.ts` (a parte no prazo, a página que não entra) e o e2e do relatório (a seção na tela,
  o botão só habilita com as seções respondidas, axe nos dois temas e 360 px).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Riscos e pendências:** plano de correções, riscos aceitos, maturidade e mapa de riscos, revisão de acessos e load
  balancer entram quando cada funcionalidade estiver na `main`.
