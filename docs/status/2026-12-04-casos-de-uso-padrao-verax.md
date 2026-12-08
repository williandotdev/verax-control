# Casos de uso: padrão Verax, exclusivos do cliente e sugestões (UC-3, UC-5 e UC-6) ⚠️ altera o build da imagem da API (04/12/2026)

- **Por quê:** pedido do responsável em 04/12/2026: "os casos de uso padrão de mercado e os exclusivos do cliente; lá deveria
  ter também sugestões para implementar. De forma simples." A tela Regras ficava em branco num cliente piloto (só listava
  as regras cadastradas para ele), e o catálogo de cenários (UC-1) não tinha API nem tela.
- **O que mudou:**
  - **Catálogo na versão (UC-6):** o `build` da API grava `dist/detection-coverage/catalog.json` (cenários e fingerprint
    atual de cada regra citada); a API lê só esse arquivo. Sem ele, em produção o catálogo fica indisponível; fora de
    produção, é montado do repositório. O inventário e a fingerprint das regras saíram de `apps/api/test/` para
    `apps/api/src/detection-coverage/inventory/` (módulo de build, o mesmo que o teste do catálogo usa).
  - **API (UC-3):** `GET /v1/detection-coverage` (todos os papéis; sugestões e resumo das regras só para quem administra)
    com o estado efetivo (a homologação) e a situação de cada cenário neste cliente (ativo ou precisa de fonte; a fonte
    com o estado e o que fazer), a cobertura por tática e as sugestões (fonte que falta destrava N casos, rota de login
    sem limite próprio, lista de IOCs vazia, nenhuma regra de IOC e, para a Verax, os casos ativos ainda em teste).
    `POST /v1/detection-coverage/requests`: o "Pedir à Verax" do administrador do cliente, gravado na trilha dele
    (`detection_coverage.request`), sem tabela nova.
  - **Tela (UC-5):** "Regras de detecção" vira "Casos de uso" (mesmo endereço), com Padrão Verax, Exclusivos deste cliente
    e Sugestões; a Verax cria a regra sugerida já preenchida.
  - **MITRE:** a tática dos achados das regras do cliente (990600 a 990602) sai da técnica, pela matriz do ATT&CK
    (`MITRE_TECHNIQUE_TACTICS`); a aba MITRE de Detecções mostra também a cobertura por tática, à parte dos alertas.
  - **Demonstração:** o mock lê o mesmo catálogo do repositório, com fontes fictícias por empresa; e2e atualizados.
- **Arquivos:** `packages/shared/src/mitre.ts`, `detection-coverage.ts` (e o teste novo `detection-coverage-client.test.ts`);
  `apps/api/src/detection-coverage/` (novo), `app.module.ts`, `weblogs/detections.ts`, `detection-rules/ioc-findings.ts`,
  `package.json` (o `build`), `Dockerfile`, `.dockerignore`; testes `src/detection-coverage/coverage.test.ts`,
  `test/detection-coverage/coverage-api.test.ts`, `catalog.test.ts`, `detections.test.ts` e `detection-rules-worker.test.ts`;
  `apps/web/src/features/detection-coverage/` (novo), `pages/admin/detection-rules-page.tsx`, `pages/detections-page.tsx`,
  `layout/navigation.ts`, `features/tour/steps.ts`, `mocks/detection-coverage-handlers.ts` (novo) e `handlers.ts`, os
  testes do painel e os e2e `regras`, `layout` e `pages`; `docs/ARQUITETURA.md`.
- **Migration:** nenhuma. **Dependências novas:** nenhuma. **Permissão nova:** nenhuma.
- **Testes:** aqui, `pnpm typecheck`; os testes do contrato no `shared`; na API, com um Postgres descartável, os do
  catálogo, da cobertura (`coverage.test.ts` e `coverage-api.test.ts`), do motor do ALB e das regras do cliente; no
  painel, a tela, o menu e o layout. No CI, as suítes inteiras e os e2e. A tabela da cobertura na aba MITRE rolava de
  lado no celular sem receber o foco (axe, `scrollable-region-focusable`): virou região com nome e `tabIndex`.
- **Ajustes da revisão (07/12/2026):**
  - **"Ativo" é a fonte ligada**, como o pedido define: a situação sai só das fontes (`active`, `needs_source`,
    `retired`), e a homologação vai à parte (coluna e detalhe "Homologação": "Homologado" ou "Em teste"). Antes, com o
    catálogo todo em teste, nenhum cliente via um caso ativo.
  - **A cobertura por tática conta só o que roda:** as técnicas cobertas e a tática coberta saem dos casos ativos e das
    regras exclusivas ligadas (`isTacticCovered`); os que precisam de fonte ficam numa coluna à parte. Antes, um cliente sem
    fonte nenhuma via 12 táticas cobertas.
  - **Nó de antes (404):** tratado como "ainda não disponível" (`isCoverageUnavailable`): a seção da aba MITRE some, e
    Casos de uso diz que o ambiente ainda não tem os casos de uso, sem as sugestões; os exclusivos seguem.
  - **"Pedir à Verax":** a tela não promete mais resposta (o pedido fica na auditoria do cliente e aparece para a Verax
    na sugestão), e a ação ganhou nome na Auditoria (com as das regras e das listas). Avisar a equipe fica para decisão.
  - **Sugestões mais simples:** GCP e Cloudflare só para quem já tem a conta (a Verax vê sempre); as duas do Cloudflare
    numa só. O "Criar regra" troca o marcador da rota mascarada (`{num}`, `{etc}`) por `*`/`**`
    (`routeGlobOfSuggestion`). O texto do CloudWatch Logs não pede mais etiqueta.
  - **Fingerprint:** o fecho dos imports ignora o código gerado do Prisma (uma migration não tira mais regra da
    homologação).
  - **Testes novos:** contrato (situação, tática coberta, sugestões, rota), API (rota declarada e vista pelo motor do ALB,
    com regra que cobre e janela de 30 dias; o catálogo em produção com o arquivo presente, ausente e quebrado; fecho sem
    código gerado), painel (404 na tela e na aba MITRE, rota mascarada) e o teste da imagem confere o `catalog.json`.
- **Fica para depois:** o corredor de evidências no CI (UC-2), que é o que homologa; até lá todos os cenários aparecem "Em
  teste" na homologação (com a fonte ligada, já rodam e alertam). Avisar a equipe da Verax de um "Pedir à Verax" (e-mail ou
  fila no console) depende de decisão do responsável.
