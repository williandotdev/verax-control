# Prazo de orientação de 4 horas úteis no incidente crítico ⚠️ altera o banco (migration) (08/12/2026)

- **Por quê:** o playbook comercial promete "Incidente crítico: orientação de um especialista em até 4 horas úteis" e a
  aplicação não acompanhava o prazo.
- **Horas úteis:** o repositório não define o termo em contrato, termos nem DPA (os textos legais ficam no plano de
  controle e são editados pelo console). A regra adotada: de segunda a sexta, das 9h às 18h, no horário de Brasília
  (`America/Sao_Paulo`, UTC-3 fixo desde 2019), fora os feriados nacionais oficiais (1º/1, Sexta-feira Santa, 21/4,
  1º/5, 7/9, 12/10, 2/11, 15/11, 20/11 e 25/12). Carnaval e Corpus Christi são ponto facultativo e contam como dia útil.
  Função pura em `packages/shared/src/business-hours.ts` (`addBusinessHours`, `businessMsBetween`, a Páscoa pelo
  algoritmo de Meeus/Jones/Butcher).
- **Relógio:** começa quando o incidente fica crítico pela primeira vez: confirmado já crítico, ou elevado a crítico ao
  anexar alertas, à mão ou pela triagem em massa (`startGuidanceClock` no `incident-summary-store.ts`). O prazo fica
  gravado (`Incident.criticalSince` e `guidanceDueAt`) e não some se a severidade baixar nem se o incidente for
  resolvido. Para quando a equipe da Verax registra a orientação ("Registrar orientação",
  `POST /v1/incidents/:id/guidance`): texto obrigatório de até 1000 caracteres, uma vez por incidente, visível ao
  cliente, na trilha de auditoria do cliente (`incident.guidance`, com o texto e se foi no prazo). Não havia no incidente
  uma ação que servisse: não há nota no incidente, e o "Primeiro passo" é texto automático.
- **Diferença de versão:** nenhuma resposta de antes ganhou campo e nenhuma permissão é nova (o painel de antes recusaria
  o `GET /v1/me` inteiro, `web-logs-skew.test.ts`). O prazo tem rotas próprias: `GET /v1/incidents/guidance?ids=`
  (os prazos de uma página ou do detalhe), `GET /v1/incidents/guidance/awaiting` (a fila da Verax),
  `GET /v1/incidents/guidance-summary` e o `POST`. Quem registra é quem tem `tenants:write`, que só a Verax tem
  (`GUIDANCE_PERMISSION`). O painel novo com um nó de antes recebe a recusa dessas rotas e só não mostra o prazo.
- **Telas:** no detalhe, a seção "Orientação até {data, hora}" com o selo (faltam X úteis, atrasada X úteis, cumprida
  em X úteis, ou com X úteis de atraso), o texto registrado e quem registrou; o mesmo selo na lista de incidentes (visão
  Incidentes da tela Detecções); para a equipe da Verax, "Críticos aguardando orientação" na visão Incidentes, pelo
  prazo, e o formulário no detalhe. O cliente vê o prazo e o cumprimento, sem o formulário. Na última hora útil antes de
  vencer, o selo fica em destaque; vencido, em vermelho.
- **Relatório executivo:** `GET /v1/incidents/guidance-summary?from=&to=` (e `summarizeCriticalGuidance` no
  `@verax/shared`): total, cumpridos, atrasados (registrados depois do prazo ou ainda sem registro com o prazo vencido),
  em andamento e o tempo útil médio até a orientação, dos incidentes cujo relógio começou no período.
- **Demonstração:** três críticos no Alfa: a chave comprometida dentro do prazo, o do root resolvido sem orientação
  (atrasado) e o do GuardDuty orientado no prazo. Os dois novos estão resolvidos: as contagens de incidentes abertos da
  demonstração não mudam.
- **Migration:** `20261208015934_incident_guidance_deadline`, só aditiva: cinco colunas que aceitam nulo, três índices,
  a chave estrangeira de quem registrou e um CHECK que as linhas de hoje (todas nulas) já cumprem. Sem preenchimento
  retroativo: o incidente já crítico antes desta versão fica sem prazo.
- **Arquivos:** `packages/shared/src/{business-hours,incident-guidance}.ts` e testes, `index.ts`;
  `apps/api/prisma/schema.prisma` e a migration; `apps/api/src/incidents/` (`incident-guidance.service.ts`, o
  controlador, o módulo, `incidents.service.ts` e `incident-summary-store.ts`); `apps/api/test/incident-guidance.test.ts`
  e `cell-host-binding.test.ts` (o corpo da rota nova na varredura);
  `apps/web/src/features/incidents/{guidance,guidance-queue}.tsx`, `incident-detail.tsx`, `incidents-api.ts`,
  `detections/{detection-list,detail-modal}.tsx`, `pages/detections-page.tsx`;
  `apps/web/src/mocks/{incidents-handlers,findings-fixtures}.ts`; `apps/web/e2e/prazo-orientacao.mock.spec.ts`.
- **Dependências novas:** nenhuma.
- **Testes:** unitários do calendário e do prazo no `@verax/shared`; os de banco (`incident-guidance.test.ts`, grupo
  `db`) no CI: começo do relógio ao confirmar e ao anexar, prazo mantido ao baixar a severidade, 403 do cliente, registro
  único auditado, 409 sem prazo e repetido, 400 do texto vazio, fila pelo prazo, resumo do período e os testes negativos
  A/B; e2e do modo mock com axe nos dois temas e 360 px sem rolagem de lado.
- **Definição de pronto:** critérios de aceite ✔ (menos o aviso por e-mail, abaixo) · testes ✔ · lint ✔ · tipos ✔ ·
  dependências n/a · regras de segurança ✔ (escrita auditada, escopo do cliente da sessão, nada de log bruto).
- **Teste manual:** como `admin_verax`, abrir um incidente crítico, registrar a orientação e conferir na trilha de
  auditoria do cliente; como cliente, ver o prazo e o texto.
- **Pendências:**
  - **Aviso por e-mail antes de vencer e ao vencer, para a equipe da Verax:** não coube. A fila de avisos
    (`Notification`) é por cliente e entrega às pessoas do cliente (`forTenant`); a equipe da Verax não é pessoa do
    cliente, então o aviso pede um destinatário novo no despachante, um tipo novo no enum (migration própria, fora de
    transação), o modelo do e-mail e uma tarefa do worker que varra os prazos. Por ora, o aviso é só na tela: o selo
    em destaque na última hora útil e "atrasada" depois, na fila da Verax e na lista.
  - **Fila consolidada no console (todos os clientes):** não há caminho de dados do nó para o plano de controle que
    sirva sem protocolo novo (a sincronização leva fontes de log e usuários do plano de controle para o nó, e o nó só
    devolve o estado delas). Fica para quando houver um relatório do nó para o plano de controle.
