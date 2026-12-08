# Mapa de riscos, revisão trimestral e diagnóstico de maturidade ⚠️ altera o banco (migration) (08/12/2026)

- **Por quê:** promessas do playbook comercial do vCISO que o produto ainda não tinha: "no início, diagnóstico de
  maturidade e mapa de riscos" e "a cada trimestre, revisão do mapa de riscos". O plano de 12 meses e a revisão de
  acessos são de outros trabalhos.
- **Tela:** **Riscos**, no grupo "Gestão" do menu, com as abas **Mapa** e **Maturidade** (`/riscos` e
  `/riscos?aba=maturidade`).
- **Quem faz o quê:** a equipe da Verax (`admin_verax`) registra e edita os riscos, confirma as sugestões da postura,
  registra a revisão trimestral e faz o diagnóstico (`tenants:write`). Todos os papéis do cliente veem o mapa, as
  revisões e o diagnóstico (`posture:read`). Administradores e analistas do cliente comentam os riscos
  (`incidents:write`); quem só lê não comenta. Nenhuma permissão nova: iria no `/v1/me`, que o painel de antes recusaria.
- **Mapa de riscos:** título, descrição, categoria, probabilidade e impacto (1 a 5), responsável, tratamento (mitigar,
  aceitar, transferir, evitar) e situação (aberto, em tratamento, monitorado, encerrado). Nível por probabilidade ×
  impacto: até 4 baixo, até 9 médio, até 16 alto, acima crítico. Matriz de calor 5×5 em `<table>`, com número e rótulo
  em cada célula; a célula filtra a lista. Sugestões a partir das reprovações críticas e altas da última varredura da
  postura (uma por checagem), que a Verax confirma e ajusta.
- **Revisão trimestral:** data, quem revisou, observação e o que mudou desde a anterior (entrou, saiu, campos
  alterados), pelo retrato do mapa guardado em cada revisão. Aviso de "Revisão vencida" depois de 90 dias (sem revisão,
  contados do primeiro risco).
- **Maturidade:** seis funções do NIST CSF 2.0, 20 perguntas (4 em Governar e Proteger, 3 nas outras), nível de 0
  (inexistente) a 5 (otimizado) com critério curto por nível, em `packages/shared/src/maturity.ts` (versão 1 do
  questionário). Histórico guardado (diagnóstico inicial e reavaliações), nota por função em barras (`role="meter"`) com
  o traço da avaliação anterior e a tabela de "Ver tabela"; a comparação escolhe qualquer avaliação anterior. No
  formulário, sugestão do produto em duas perguntas: o padrão de configuração da nuvem (PR) pela nota da postura e a
  revisão da cobertura (DE) pelas táticas do MITRE com detecção; nunca o nível 5. A Verax confirma.
- **Relatório executivo:** `RiskMapSummaryService.summary()` (exportado pelo `RisksModule`) e
  `GET /v1/risk-map/summary`: nota por função do diagnóstico mais recente, riscos em aberto por nível e por célula da
  matriz e a situação da revisão (`lastReviewedAt`, `dueAt`, `overdue`).
- **Auditoria:** `risk.create`, `risk.update`, `risk.comment`, `risk_review.create` e `maturity_assessment.create`, na
  trilha do cliente, com os nomes em português na tela Auditoria.
- **Demonstração (`dev:mock`):** a Alfa tem oito riscos (um encerrado), comentários, uma revisão de 40 dias atrás, duas
  sugestões da postura e dois diagnósticos (o inicial de 95 dias atrás e uma reavaliação de 10 dias atrás).
- **Nó de antes:** o painel novo com um nó sem as rotas mostra "Ainda não disponível", sem erro.
- **Migration:** `20261208020143_risk_map_maturity`, só aditiva: quatro tabelas novas (`Risk`, `RiskComment`,
  `RiskReview`, `MaturityAssessment`) com CHECKs dos valores do contrato (o teste das migrations a confere sozinho).
- **Arquivos:** `packages/shared/src/{maturity,risks}.ts` (e testes), `apps/api/src/risks/`,
  `apps/api/prisma/schema.prisma`, a migration, `apps/api/src/common/prisma/tenant-scope.ts`, `apps/api/src/app.module.ts`,
  `apps/api/test/risks.test.ts`, `apps/web/src/features/risks/`, `apps/web/src/pages/risks-page.tsx` (e teste),
  `apps/web/src/mocks/risks-handlers.ts`, menu, rotas, rótulos da auditoria e os e2e (`riscos.mock.spec.ts`, as listas
  de `pages`, `mock-coverage` e `layout`).
- **Dependências novas:** nenhuma.
- **Testes:** contrato no `packages/shared` (questionário, notas, comparação, sugestões, nível, revisão e o que mudou).
  Banco (grupo `db`, no CI): isolamento entre clientes, papéis (o cliente lê e comenta; só a Verax escreve), auditoria,
  sugestões da postura, revisão vencida, diagnóstico e o resumo. Painel: teste da tela (matriz, filtro, papéis, revisão
  vencida, maturidade, nó de antes) e e2e no modo mock (fluxos da Verax e do cliente, axe nos dois temas, 360 px sem
  rolagem de lado).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ (locais; `db` no CI) · lint ✔ · tipos ✔ · dependências n/a ·
  regras de segurança ✔ (escopo da sessão, autor da sessão, nada de log bruto).
- **Teste manual:** com um cliente de verdade, a Verax registra um risco, confirma uma sugestão da postura, faz o
  diagnóstico inicial e registra a revisão; o administrador do cliente comenta.
- **Ligação com o plano de correções (PR seguinte, depois do `feat/plano-de-correcoes` na `main`):** no detalhe do risco,
  "mitigar" mostra as correções com o risco como origem e o "Criar correção" da Verax; "aceitar" mostra o aceite do risco
  (`kind` = `risk`), que o administrador do cliente registra (`features/risks/risk-treatment.tsx`). A API do plano
  confere que o risco é do cliente (404 se não for) e grava o título que ela conhece, não o do corpo; o teste do plano
  que usava um risco inventado passou a usar a origem "revisão de acessos". Testes: banco (`risks.test.ts`, no CI) e
  tela (`risks-page.test.tsx`).
