# Cobertura do MITRE em trecho que abre e fecha (10/12/2026)

- **Por quê:** o responsável quer a tabela "Cobertura: o que as regras sabem detectar", na faixa do MITRE de Detecções,
  num trecho expansível, como a "Ver tabela completa" das táticas logo acima.
- **O que mudou:**
  - O título fica à vista. A tabela e o texto de explicação vão para um trecho que abre e fecha, fechado na abertura,
    com o resumo no rótulo: "Ver a cobertura (N de 14 táticas cobertas)".
  - O carregamento, o erro com "Tentar de novo" e o aviso de catálogo ausente continuam fora do trecho, à vista.
  - O `Collapsible` da tabela de relatório passou a ser exportado e é o mesmo nos dois lugares.
- **Arquivos:** `apps/web/src/features/detection-coverage/mitre-coverage.tsx`,
  `apps/web/src/features/reports/report-table.tsx`, o teste `mitre-coverage.test.tsx` e o e2e `regras.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** a tabela começa fechada e abre pelo rótulo (unitário e e2e no modo mock).
- **Compatibilidade:** só o painel; nada muda na API nem no nó.
