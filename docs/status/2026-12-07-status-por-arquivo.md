# Registro por arquivo e teste de migrations sem lista à mão ⚠️ altera o `CLAUDE.md` (07/12/2026)

- **Por quê:** quase todo PR conflitava com todo PR em dois lugares: o `docs/STATUS.md`, onde cada PR acrescentava a
  entrada no mesmo ponto do fim do arquivo, e o `apps/api/test/aws-onboarding-migration.test.ts`, que listava à mão o
  nome de cada migration nova (uma constante e duas listas). Dois PRs com entrada no registro ou com migration sempre
  conflitavam.
- **Registro:** cada entrada nova é um arquivo novo em `docs/status/`, com o nome `AAAA-MM-DD-slug.md`. A regra e o
  modelo estão em `docs/status/README.md`. O `docs/STATUS.md` fica como histórico, sem reescrever nada: só ganhou um
  aviso no topo. As entradas antigas não foram migradas.
- **Teste de migrations:** acha as migrations pela pasta e exige, de todas a partir da do onboarding da AWS, o mesmo de
  antes (nada de `DROP`, `DELETE FROM`, `UPDATE`, `TRUNCATE` nem `ALTER COLUMN`). As exceções, que de propósito trocam
  algo, ficam numa lista curta (`NOT_ADDITIVE`, hoje com quatro: a nota dos flow logs, a base dos casos, os contratos
  dos ataques web e o modelo 4 do papel de leitura), e o teste confere que cada uma existe e troca mesmo algo. Migration
  nova aditiva não mexe no teste; migration nova não aditiva quebra o teste até entrar na lista, com o teste dela. A
  regra ficou mais forte em cinco migrations que a lista antiga não conferia (as duas do Cloudflare por OAuth, a do
  autovacuum, a dos ataques web e a do desfecho), e todas passam. O outro teste com a mesma ideia
  (`aws-keyless-migration.test.ts`) já lia a pasta com exceções; nenhum outro lista as migrations à mão.
- **Instruções:** `CLAUDE.md` (registro, definição de pronto, estrutura do repositório e uma convenção de migrations),
  `README.md` e `docs/runbooks/cloudflare-oauth.md` apontam para `docs/status/`. As menções ao `docs/STATUS.md` em
  comentários de código e na arquitetura citam entradas antigas e ficaram como estão.
- **Arquivos:** `docs/status/README.md`, `docs/status/2026-12-07-status-por-arquivo.md`, `docs/STATUS.md` (só o
  aviso), `CLAUDE.md`, `README.md`, `docs/runbooks/cloudflare-oauth.md` e
  `apps/api/test/aws-onboarding-migration.test.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** `prettier --check` nos arquivos mudados; ESLint no teste; o `aws-onboarding-migration.test.ts` num
  Postgres 18 descartável, 17 de 17. Prova: com uma migration de teste que acrescenta e apaga uma coluna, o teste novo
  quebra apontando o nome dela; com uma só aditiva, passa sem mexer no teste (e o teste antigo quebrava, que era o
  conflito). A pasta de prova foi apagada.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos (CI) · dependências n/a · regras de
  segurança ✔
- **Teste manual:** nenhum.
- **Riscos e pendências:** os PRs abertos que ainda acrescentam no `docs/STATUS.md` e no teste de migrations entram
  antes deste. Ao atualizar este com a `main`, o conflito no teste se resolve ficando com a versão nova, mantendo os
  testes próprios que eles acrescentaram e pondo na `NOT_ADDITIVE` as migrations deles que trocam um CHECK.
