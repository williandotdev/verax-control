# Registro de execução: uma entrada por arquivo

Desde 07/12/2026, cada entrada do registro de execução é um arquivo novo nesta pasta. O [`docs/STATUS.md`](../STATUS.md)
fica como histórico do que veio antes e não recebe entrada nova. Assim, dois PRs em paralelo nunca escrevem no mesmo
ponto do mesmo arquivo e não conflitam por causa do registro.

## A regra

- **Uma entrada nova = um arquivo novo** nesta pasta. Não acrescente entrada no `docs/STATUS.md` nem num arquivo de
  outro PR.
- **Nome:** `AAAA-MM-DD-slug.md`: a data do dia e o assunto em poucas palavras, minúsculas, sem acento, separadas por
  hífen (por exemplo, `2026-12-07-status-por-arquivo.md`). Se já houver um arquivo com o mesmo nome, mude o slug.
- **Completar a própria entrada** (a revisão pediu um ajuste, o CI quebrou): edite o arquivo dela, no mesmo PR ou num
  PR seguinte. A entrada de outro trabalho não se edita; um assunto novo, mesmo que ligado a ela, ganha arquivo próprio.
- **Desvio em relação ao plano:** registre na própria entrada, num item **Desvio**. A tabela de desvios do topo do
  `STATUS.md` fica como histórico.
- **Ordem:** a do nome. A lista da pasta é a linha do tempo.

## Modelo

```markdown
# Assunto da entrada ⚠️ altera `infra/` e o banco (migration) (07/12/2026)

- **Por quê:** o problema ou o pedido, em uma ou duas frases.
- **O que mudou:** o comportamento novo, do ponto de vista de quem usa.
- **Arquivos:** os principais, ou as pastas.
- **Dependências novas:** nenhuma (ou nome, versão fixa e motivo). **Migration:** nenhuma (ou o nome).
- **Testes:** o que rodou e o resultado.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** o que o responsável precisa conferir.
- **Riscos e pendências:** o que ficou para depois e por quê.
```

O aviso ⚠️ no título só entra quando a mudança toca `infra/`, `.github/`, o módulo `auth`, `.claude/`, o `CLAUDE.md`,
IAM ou o banco (migration). Item que não se aplica sai, em vez de ficar vazio.
