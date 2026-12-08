# PDF do relatório executivo: a página do load balancer cabe na folha (08/12/2026)

- **Por quê:** no PDF gerado da `main` (#310), a página do load balancer tinha corpo mais alto que o espaço: os cartões
  e a tabela subiam por cima do título e do subtítulo, e "4.538.700" passava da borda do cartão (mensal e semanal).
- **O que mudou:** na página do load balancer, cartões compactos (`Cards compact`: menos altura, número de 30 pt), milhões
  abreviados no cartão ("4,5 mi"; o número exato segue no título) e a tabela com os 4 endereços de mais requisições
  (3 quando há o aviso de números parciais), do maior para o menor; o subtítulo diz quando a tabela não leva todos.
  Em todas as páginas, o corpo alinha ao pé com `safe flex-end`: se um dia não couber, transborda para baixo (cortado
  pela folha), nunca por cima do título.
- **Arquivos:** `apps/web/src/features/executive-report/alb-pages.tsx`, `document-parts.tsx`,
  `executive-document.css`, `alb.test.tsx` (era `.ts`) e `apps/web/e2e/relatorio-executivo.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança.
- **Testes:** unidade da página (as linhas, a ordem, o subtítulo e o número abreviado) e, no e2e do PDF, uma conferência
  na folha de impressão de que nenhuma página tem o corpo por cima do título nem número maior que o cartão (pegava os
  dois defeitos antes da correção).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔ (só CSS e componente; sem `style` na linha; CSP intocada)
- **Teste manual:** no `dev:mock`, "Exportar PDF" no relatório mensal e no semanal e conferir a página "Load balancer".
