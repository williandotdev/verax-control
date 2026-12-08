# Testes da API sem Docker na máquina de desenvolvimento ⚠️ altera o `CLAUDE.md` (07/12/2026)

- **Por quê:** decisão do responsável de parar de usar Docker na máquina de desenvolvimento sempre que possível. O
  `globalSetup` do Vitest da API aplicava as migrations antes de qualquer teste e falhava sem `TEST_DATABASE_URL`, então
  até teste puro (como o `src/aws/wazuh-source-health.test.ts`) pedia um Postgres em Docker.
- **O que mudou:** os testes da API ficam em dois grupos (`projects` do Vitest), sem mover arquivo e sem lista à mão.
  O `apps/api/test/support/test-groups.ts` lê cada arquivo de teste e segue os imports relativos que caem em `test/`
  (o suporte e as fixtures): vai para `db` quem chega a `inject('testDatabaseUrl')` ou a `TEST_DATABASE_URL` (o
  `create-app.ts`, o `own-database.ts` ou o próprio teste); o resto é `unit`. Teste novo com banco cai em `db` sozinho.
  O `global-setup.ts` só roda no grupo `db`.
- **Comandos:** `pnpm --filter @verax/api test` roda os dois grupos, como antes (o CI usa este).
  `pnpm --filter @verax/api test:unit` roda só o `unit`, sem banco e sem Docker. `pnpm test:unit` na raiz roda o
  `test:unit` da API, o `test` dos outros pacotes e os testes das regras de lint e dos scripts.
- **Nada some no CI:** com `CI=true` e sem `TEST_DATABASE_URL`, o grupo `db` falha no `global-setup.ts` (nunca é
  pulado). O grupo `unit` é sempre "todos menos os do banco", então a soma é a suíte inteira; se a classificação não
  achar nenhum teste com banco, a configuração quebra. Um teste do `unit` que use o banco por outro caminho quebra alto,
  porque o grupo não tem o `global-setup.ts` e o `inject` volta vazio.
- **Instruções:** seção "Ambiente local" no `CLAUDE.md` (localmente: typecheck, lint e `test:unit`; banco e Wazuh no
  CI) e o `README.md` sem mandar subir Docker para testar.
- **Arquivos:** `apps/api/vitest.config.ts`, `apps/api/test/support/test-groups.ts`,
  `apps/api/test/support/global-setup.ts` (só a mensagem sem a variável), `apps/api/package.json`, `package.json`,
  `CLAUDE.md` e `README.md`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** 312 arquivos de teste na API: 142 no `unit` e 170 no `db`. `pnpm --filter @verax/api test:unit` sem
  `TEST_DATABASE_URL` e sem Docker: 142 arquivos e 3159 testes passando, em cerca de 70 s (1 min 18 s com o
  `prisma generate`). `vitest run --project db` com `CI=true` e sem a variável: falha no `global-setup.ts`, código 1.
  Typecheck da API ✔. O grupo `db` rodou no CI do PR, com o mesmo total da `main` (312 arquivos e 5838 testes no run
  da `main` em `2e3bea2e`).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ (`unit` local, `db` no CI) · lint ✔ · tipos ✔ ·
  dependências n/a · regras de segurança ✔
- **Teste manual:** nenhum.
- **Riscos e pendências:** a classificação olha o texto dos imports; um teste que chegue ao banco por um caminho fora de
  `test/` (um helper em `src/` que importe o suporte) cairia no `unit` e quebraria no `test:unit` e no CI, nunca em
  silêncio. O `playwright.fullstack.config.ts` do painel ainda cita o `docker compose` na mensagem de erro; ele roda só
  no CI.
