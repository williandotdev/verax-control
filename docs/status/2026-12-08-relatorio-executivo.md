# Relatório executivo semanal e mensal, com o PDF no visual do playbook (08/12/2026)

- **Por quê:** o playbook comercial promete "todo mês: relatório executivo, reunião e plano de correções com responsável e
  prazo", e o produto não tinha o relatório. O responsável pediu semanal e mensal, exportável em PDF no visual padrão da
  Verax (o do Playbook Comercial).
- **O que mudou:**
  - Tela nova **Relatório executivo** (`/relatorio-executivo`), num grupo novo do menu, **Gestão**, para todos os papéis
    (`reports:read`). Seletor de tipo (mensal ou semanal) e de período (o corrente, em andamento, e os 12 fechados antes
    dele); o padrão é o último mês fechado. Na tela, o layout do painel.
  - Rota nova `GET /v1/reports/executive?kind=week|month&start=AAAA-MM-DD`: semana de segunda a domingo ou mês de
    calendário, no fuso `America/Sao_Paulo`, com o período anterior do mesmo tipo para a comparação. Agrega com os cálculos
    que os relatórios já usavam (resumo, incidentes e MITRE), sem consulta nova e sem log do cliente.
  - Seções desta entrega: resumo em números (alertas, casos, incidentes, tempo até tratar e resolver, por severidade,
    contra o período anterior), incidentes do período (nota de risco, status e responsável), postura (nota e tendência no
    período) e cobertura de detecção (táticas e técnicas cobertas, casos de uso ativos e as táticas mais vistas).
  - **Exportar PDF:** a impressão do navegador, com uma folha própria no visual do playbook: slides 16:9 (960 x 540 pt),
    capa navy com a marca e os círculos, uma seção por página, rótulo numerado em mono, números grandes e o rodapé
    "VERAX CONTROL" com o número da página. Nome do arquivo `Relatorio-Verax-2026-11` ou `Relatorio-Verax-2026-S48`.
    Página sem dado não entra. Sem biblioteca de PDF (a CSP do painel não deixa) e sem mudar a CSP.
  - Modo de demonstração: um período inteiro de dados fictícios, sempre igual para o mesmo período.
- **Fora desta entrega (dependem de outras branches):** plano de correções, riscos aceitos, prazo dos incidentes
  críticos, maturidade e mapa de riscos, revisão de acessos privilegiados, load balancer e "Próximos passos". Entram
  quando a funcionalidade de cada uma estiver na `main`.
- **Arquivos:** `packages/shared/src/executive-report.ts`, `apps/api/src/reports/reports.{controller,service}.ts`,
  `apps/web/src/features/executive-report/`, `apps/web/src/pages/executive-report-page.tsx`,
  `apps/web/src/mocks/executive-report.ts`, `apps/web/src/mocks/reports-handlers.ts`, `apps/web/src/layout/navigation.ts`,
  `apps/web/src/routes/router.tsx` e `docs/ARQUITETURA.md` (seção "Relatório executivo").
- **Dependências novas:** `@fontsource/jetbrains-mono` 5.3.1 (OFL-1.1, publicada em 06/12/2026, fora da quarentena de
  24 h), a fonte mono do PDF, carregada pela API FontFace com nome próprio (não muda a fonte do painel). A sans é a Inter
  Variable que a base visual (`@verax/ui-theme`) já carrega. **Migration:** nenhuma. **Variável de ambiente:** nenhuma
  (ligado por padrão).
- **Testes:** `packages/shared/src/executive-report.test.ts` (bordas do período: virada de mês e de ano, domingo às 23:59 em
  São Paulo já segunda em UTC, semana ISO 53, começo inválido), `apps/api/test/executive-report.test.ts` (grupo `db`, no CI:
  contagens, isolamento por cliente, padrões e recusas), `apps/web/src/features/executive-report/model.test.ts`,
  `apps/web/src/mocks/executive-report.test.ts` e `apps/web/e2e/relatorio-executivo.mock.spec.ts` (axe nos dois temas, 360
  px sem rolagem de lado, o PDF com `page.pdf({ preferCSSPageSize: true })`: todas as páginas 960 x 540 pt e uma por
  seção).
- **Definição de pronto:** critérios de aceite ✔ (das seções que já têm dado) · testes ✔ (o `db` no CI) · lint ✔ · tipos ✔
  · dependências ✔ · regras de segurança ✔
- **Teste manual:** PDFs de exemplo do modo de demonstração gerados fora do repositório para o responsável.
- **Riscos e pendências:** a nota de postura por dia é a média das contas com varredura no dia (a nota do cliente pondera
  pelas checagens; com uma conta só, é a mesma). A cobertura de detecção é a de hoje, não a do fim do período. O nó de
  antes responde 400 na rota nova (o painel mostra o erro até o nó ser atualizado).
