# Relatório executivo: maturidade e mapa de riscos (08/12/2026)

- **Por quê:** o mapa de riscos e o diagnóstico de maturidade (#295) entraram na `main` com a rota do resumo para o
  relatório executivo.
- **O que mudou:**
  - Seção **Maturidade e mapa de riscos** na tela: a nota geral (0 a 5, NIST CSF 2.0) com o nível e a data do
    diagnóstico, a nota de cada função, os riscos em aberto por nível (com ícone e rótulo) e a revisão do mapa.
  - Duas páginas no PDF, cada uma só com dado: **Maturidade** (barras das seis funções e a nota geral) e **Mapa de
    riscos** (a matriz 5×5 com a contagem por célula, os riscos por nível e a revisão: a data da última e o vencimento da
    próxima ou o atraso). Os gráficos são SVG com classes (a CSP não deixa `style` na linha).
  - É a situação de hoje, não a do período: vem de `GET /v1/risk-map/summary`. Com o nó de antes (404), a seção some.
- **Arquivos:** `apps/web/src/features/executive-report/risk-map-*.ts(x)`, `executive-document.css`,
  `apps/web/src/pages/executive-report-page.tsx` e `apps/web/e2e/relatorio-executivo.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **Variável de ambiente:** nenhuma.
- **Testes:** `risk-map.test.ts` (as páginas que entram e os títulos) e o e2e do relatório (a seção na tela, as duas
  páginas no PDF de demonstração, axe nos dois temas e 360 px).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Riscos e pendências:** a nota da maturidade e os riscos são os de hoje, mesmo num período antigo (a rota não tem
  histórico por data).
