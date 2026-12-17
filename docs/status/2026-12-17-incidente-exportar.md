# Exportar o incidente em PDF e JSON, com cada alerta detalhado (17/12/2026)

- **Por quê:** o responsável pediu, no fim da tela do incidente, a opção de exportar tudo o que há sobre ele, com os
  alertas detalhados.
- **O que mudou:** o detalhe do incidente ganhou a seção "Exportar", a última, depois do MITRE, com "Exportar PDF" e
  "Exportar JSON". Os dois pedem à API o documento inteiro (`GET /v1/incidents/:id/export`, a mesma permissão do
  detalhe, no escopo do cliente da sessão): o incidente, o histórico com a conclusão, a orientação da Verax, as correções
  ligadas a ele e cada alerta da linha do tempo com o evento, os comentários, a evidência, o que mudou e a severidade
  ajustada. O JSON baixa como veio (`incidente-<título>-<começo do id>-<dia>.json`). O PDF é a impressão do navegador,
  como o relatório executivo: um documento em A4, com as seções da tela e cada alerta detalhado (quando, severidade,
  status, fonte, regra, conta ou agente, região, recurso, ator, evento, MITRE, "O que aconteceu", o resumo da evidência e
  os comentários); o evento do alerta fica só no JSON, e o PDF diz isso. Enquanto monta, o botão mostra "Montando…"; a
  falha aparece na seção, e o nó de antes (sem a rota) recebe o aviso de que a exportação chega com a atualização.
  A exportação só lê: nada é gravado no banco nem em arquivo no servidor. Detalhes em `docs/ARQUITETURA.md`,
  "Exportação do incidente".
- **Arquivos:** `packages/shared/src/incident-export.ts` (contrato); `apps/api/src/incidents/incident-export.service.ts`,
  a rota em `incidents.controller.ts` e o `FindingsModule` global (`apps/api/src/findings/findings.module.ts`);
  `apps/web/src/features/incidents/incident-export*.{ts,tsx,css}` e `history-text.ts`;
  `apps/web/src/features/findings/explanation.ts` (a explicação do alerta, agora também fora do hook); a rota na
  demonstração (`apps/web/src/mocks/incidents-handlers.ts`, com as correções da mesma loja da tela Correções).
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Diferença de versão:** rota nova, nenhum campo novo nos contratos de antes. O painel novo num nó de antes recebe 404
  e avisa; o painel de antes não tem o botão.
- **Testes:** `packages/shared` 1.068 ✔ (o contrato: estrito, a ordem dos alertas, a orientação de outro incidente, os
  tetos); `apps/api` 3.634 sem banco ✔ (a montagem, a ordem, 4 alertas por vez, o alerta expurgado no meio, os papéis) e
  `test/incident-export.test.ts` com banco, que roda na CI (o documento completo, nada gravado, 400/404, isolamento entre
  clientes); `apps/web` 1.583 ✔ (a seção no fim do detalhe, "Montando…", o PDF com as seções e cada alerta e sem o
  evento, o título da impressão, o JSON baixado e validado, a falha e o nó de antes). Tipos (`pnpm typecheck`), lint e
  formatação dos arquivos mexidos e o build do painel ✔.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** num incidente com alertas do CloudTrail e do GuardDuty, "Exportar PDF" e "Salvar como PDF" no
  Chrome: conferir a capa, o rodapé com a página, cada alerta e que nada da tela atrás sai no papel (também com o tema
  escuro). "Exportar JSON": conferir o nome do arquivo e o evento de cada alerta.
- **Riscos e pendências:** o PDF depende da impressão do navegador (o rodapé com o número da página usa as caixas de
  margem do `@page`, que o Chrome tem; outro navegador pode sair sem rodapé). Fora, por ora: a contenção (as listas do
  WAF ao vivo), a trilha da triagem e os casos, o histórico de cada correção e as amostras da evidência no PDF (estão no
  JSON). Chega aos clientes com a versão nova do nó e do painel.
