# Comentário de código que aparecia na tela dos relatórios (08/12/2026)

- **Por quê:** a frase "// Rola por dentro no celular: o foco pelo teclado deixa ler as colunas da direita sem mouse."
  aparecia como texto nas tabelas dos relatórios. Era um comentário `//` solto entre as tags do JSX (dentro do
  `Collapsible`), e o React mostra esse texto na tela.
- **O que mudou:**
  - a frase saiu de todos os lugares: `report-table.tsx` (o que aparecia na tela), `mitre-coverage.tsx` e a variante em
    `detection-list.tsx` (nesses dois era só comentário);
  - teste novo `apps/web/src/jsx-comment-text.test.ts`: lê os `.tsx` do painel e do console (`import.meta.glob`, sem
    dependência nova) e falha se algum texto JSX começar com `//` ou `/*`. O ESLint daqui não tem a regra do plugin do
    React para isso. Conferido: com a linha antiga de volta, o teste acusa o arquivo e a linha.
- **Arquivos:** `apps/web/src/features/reports/report-table.tsx`, `features/detection-coverage/mitre-coverage.tsx`,
  `features/detections/detection-list.tsx`, `src/jsx-comment-text.test.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança.
- **Testes:** os dos relatórios, da cobertura, da lista de detecções e o novo (57 de 57) localmente.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança n/a (só tela).
