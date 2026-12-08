# Relatório executivo: plano de correções, riscos aceitos e próximos passos (08/12/2026)

- **Por quê:** o playbook comercial promete "todo mês: relatório executivo, reunião e plano de correções com responsável
  e prazo". O plano de correções e o aceite de risco (#296) entraram na `main` com o resumo do mês para o relatório.
- **O que mudou:**
  - Seções **Plano de correções** (feitas no período, atrasadas, próximas em 30 dias e abertas, com a lista dos próximos
    passos: prioridade, prazo, responsável e status) e **Riscos aceitos** (os aceites em vigor, quem aceitou e até
    quando) na tela.
  - Três páginas no PDF, cada uma só com dado: **Plano de correções** (os números), **Riscos aceitos** (a tabela) e
    **Próximos passos** (as atrasadas e as dos próximos 30 dias), esta no fim, para fechar a reunião.
  - Vem de `GET /v1/remediation-summary?month=AAAA-MM`. O resumo é por mês: a semana pede o mês em que começa e, se
    virar o mês, o seguinte, e conta só as ações feitas dentro dela; atrasadas, próximas e aceites são os da referência
    mais nova. Com o nó de antes (404), as seções somem.
- **Arquivos:** `apps/web/src/features/executive-report/remediation-*.ts(x)`, `executive-document.css`,
  `apps/web/src/pages/executive-report-page.tsx` e `apps/web/e2e/relatorio-executivo.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **Variável de ambiente:** nenhuma.
- **Testes:** `remediation-summary.test.ts` (os meses da semana que vira o mês, as feitas dentro da semana sem repetir,
  as páginas que entram e a ordem dos próximos passos) e o e2e do relatório (as seções na tela, as páginas no PDF de
  demonstração, axe nos dois temas e 360 px).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Riscos e pendências:** o status das ações é o de hoje (regra do resumo do plano): uma ação atrasada no fim de um mês
  passado e feita depois aparece como feita.
