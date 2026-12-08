# Relatório executivo: load balancer e revisão de acessos (08/12/2026)

- **Por quê:** as duas seções do relatório executivo que esperavam outras entregas (os relatórios do ALB por endereço,
  #303, e a revisão trimestral de acessos, #304) e o relatório com maturidade, riscos e correções (#302).
- **O que mudou:** duas seções novas na tela e duas páginas novas no PDF (`window.print`, no visual do playbook).
  **Load balancer:** requisições, barradas pelo WAF, endereços e fora do padrão no período, os principais endereços e os
  fora do padrão com o motivo em uma frase; aviso de números parciais quando o período começa antes dos 35 dias
  guardados. **Revisão de acessos:** a situação de hoje (em dia, vence em breve, vencida ou nunca revisado), quando e
  quem concluiu a última, identidades e marcadas para remover, o vencimento e a em andamento.
- **API:** rota nova `GET /v1/reports/executive/alb?kind=week|month&start=AAAA-MM-DD` (`findings:read`, só com os logs
  do balanceador ligados no nó; senão 404), contrato `executiveAlbSchema` em `@verax/shared`. A revisão de acessos usa a
  rota que já existe (`GET /v1/access-reviews/status`). Desenho em `docs/ARQUITETURA.md`, "Relatório executivo".
- **Dados:** só o agregado por endereço e hora que já existe (`WebAddressHour`, 35 dias); nenhuma linha de log, nada
  novo guardado.
- **Papéis:** a seção do ALB aparece para todos os papéis do cliente (a permissão de ler os alertas); a da revisão de
  acessos, só para quem lê os usuários (administrador do cliente e a equipe da Verax). Analista e somente leitura ficam
  sem ela, como o nó de antes (404). Sem permissão nova no `/v1/me`.
- **Arquivos:** `packages/shared/src/executive-alb.ts`, `apps/api/src/weblogs/map/executive-alb.controller.ts`,
  `apps/api/src/weblogs/settings/web-logs.module.ts`, `apps/web/src/features/executive-report/alb-*` e
  `access-review*`, `executive-document.tsx` e `.css` (ordem das páginas e a célula mono), a página do relatório e o
  modo de demonstração (`apps/web/src/mocks/alb-addresses.ts`).
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** unidade do recorte (`executive-alb.test.ts`), das páginas do PDF (`alb.test.ts`, `access-review.test.ts`)
  e da tela do relatório; teste de banco do recorte sobre o agregado real (`test/web-addresses.test.ts`) e da rota
  desligada (`test/web-logs-disabled.test.ts`), que rodam só no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔ (sem `style` na linha, sem fonte externa, nada de `eval`/WebAssembly/worker em blob; CSP intocada)
- **Teste manual:** no `dev:mock`, abrir o relatório executivo da Alfa como administrador e conferir as seções "Load
  balancer" e "Revisão de acessos" e as páginas no "Exportar PDF"; como analista, conferir que a revisão de acessos some.
- **Riscos e pendências:** o relatório de um período com mais de 35 dias atrás mostra o ALB parcial ou vazio (o agregado
  só guarda 35 dias); o relatório mensal agendado (job) ainda não leva estas seções.
