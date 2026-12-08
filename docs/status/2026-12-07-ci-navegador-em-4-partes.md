# CI mais rápido: navegador em 4 partes e PR só de documentação (07/12/2026)

- **Por quê:** o job "Testes de navegador" era o caminho crítico dos PRs (~24 min sem fila, picos de 35, já passou
  do limite de 45). Pedido do responsável em 07/12/2026: diminuir o tempo do PR até a `main`.
- **Navegador em 4 partes:** matriz `e2e-parte` com o `test:e2e` do painel em `--shard=N/4` e as suítes pequenas
  uma por parte (API real na 2, build único na 3, console na 4). O check obrigatório "Testes de navegador" virou o
  agregador `e2e` (`always()`), que só passa com as 4 partes aprovadas ou puladas num PR só de documentação. Só a
  parte 2 faz o `pnpm build`; o Playwright instala só o `chromium-headless-shell`. Timeout de 20 min por parte.
- **PR só de documentação** (`docs/**` e `*.md` fora de `detections/`, `scripts/ci-mudancas.sh` com os cenários em
  `scripts/test-ci-mudancas.sh`): os jobs pesados do `ci.yml` e do `iac.yml` ficam pulados pelo `if` do job, o que
  conta como sucesso no check obrigatório. Lint, `security.yml` e Checkov rodam sempre; push na `main` e
  `workflow_call` rodam tudo. Seção "CI dos PRs" da ARQUITETURA.
- **Arquivos:** `.github/workflows/ci.yml`, `.github/workflows/iac.yml`, `scripts/ci-mudancas.sh`,
  `scripts/test-ci-mudancas.sh`, `docs/ARQUITETURA.md` e `docs/STATUS.md`. Sem mudança no `release.yml`,
  `deploy.yml`, `versao-no.yml`, nas permissões, no OIDC ou nos segredos. Os 18 nomes do ruleset continuam iguais.
- **Dependências novas:** nenhuma (nenhuma action nova). **Migration:** nenhuma. **Infra e IAM:** nada.
- **Testes:** `actionlint` 1.7.12 e `zizmor` 1.31.1 (persona regular) sem achado; `shellcheck` e os 20 cenários do
  classificador; a divisão do Playwright conferida com `--list` (91, 91, 91 e 90 testes).
- **Medido no CI do PR (#289):** as partes levaram 8,9, 7,0, 7,2 e 8,3 min, contra ~24 min do job único (mediana de
  43 execuções). Os 367 testes de navegador passaram (363 do shard, mais 4, 7 e 30 das suítes pequenas). Do primeiro
  workflow ao último job, 14,5 min, contra 27 a 34 min em 4 PRs de antes. O último job agora é o "Testes" (11,4 min).
  No PR de rascunho só com um `.md` (#290, fechado sem mesclar), os 18 checks exigidos apareceram (11 com sucesso e
  7 pulados pelo `if` do job), e tudo terminou em 5,1 min.
