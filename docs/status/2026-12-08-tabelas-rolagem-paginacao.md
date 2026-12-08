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
    navegador (25 por página; 10, 25 ou 50; só aparece quando passa de 10 linhas) e o CSV com todas as linhas. Saiu um
    comentário que aparecia como texto em cima da tabela.
  - **Load balancer:** os principais IPs (até 50), as principais rotas, os erros 5xx por rota (até 50 cada) e os user
    agents (até 40) no quadro, paginados no navegador; trocar o período ou o balanceador volta à primeira página. As
    listas são limitadas pela API e a análise dos IPs usa o conjunto: sem paginação na API.
- **Arquivos:** `packages/ui-theme/theme.css`, `apps/web/src/components/data-table.tsx`,
  `apps/web/src/lib/use-client-page.ts`, `apps/web/src/features/reports/report-table.tsx`,
  `apps/web/src/features/alb-reports/alb-reports-view.tsx` e os testes.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança.
- **Testes:** unidade do quadro, do tamanho da página e da paginação no navegador (`components.test.tsx`) e da tabela
  dos principais IPs (páginas, tamanho e volta à primeira ao trocar o balanceador); e2e do load balancer e das telas com
  `DataTable`.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
  (só CSS e componente; sem `style` na linha)
- **Teste manual:** no `dev:mock`, Detecções › Balanceador: a tabela dos principais IPs rola por dentro com o cabeçalho
  fixo, "Próxima página" traz os demais e "Por página" troca o tamanho; numa tela de cadastro (Usuários), a tabela fica
  no quadro.
- **Riscos e pendências:** as demais tabelas soltas do painel e as do console entram na parte 2.
