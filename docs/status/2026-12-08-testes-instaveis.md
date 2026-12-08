# Três testes instáveis do CI corrigidos pela causa (08/12/2026)

- **Por quê:** três testes falhavam de vez em quando sem nada errado no código mudado:
  - na `main`, o pulso da Torre (`tower-posture-assets`) recebia `agents: null`;
  - num PR, o cancelamento no meio da triagem em massa (`triage-ops-job`) recebia 409;
  - num PR, a linha dos filtros da tela Detecções passava dos 15 s.
- **Causas:**
  - a sincronização dos agentes (`WazuhAgentsSync`) apaga os agentes de todo cliente que não é o do nó. No banco de teste,
    dividido entre arquivos que rodam ao mesmo tempo, isso apagava os agentes que o teste da Torre acabara de gravar;
  - o teste da triagem pedia o cancelamento no gancho do lote sem esperar a resposta. Num runner lento, o worker
    terminava as partes que faltavam antes do pedido chegar, e a operação já concluída recusava o cancelamento (409);
  - o teste da tela Detecções fazia a jornada inteira dos filtros num `it` só, com muita digitação.
- **O que mudou:**
  - `WazuhAgentsSync` aceita `tenantIds`, só para os testes, como as outras tarefas de sistema (`triage-ops`,
    `wazuh-usage`). Com ele, a limpeza de "agente de outro cliente" só alcança esses clientes. No nó nada muda: o worker
    não passa a opção. O teste dos agentes passa os seus dois clientes e agora confere `removed: 2` exato;
  - o `onBatch` da tarefa `triage-ops` pode devolver uma promessa, e o lote seguinte espera por ela. Os dois testes que
    cancelam no meio esperam a resposta dentro do gancho, então o cancelamento entra sempre entre os lotes certos;
  - a linha dos filtros da tela Detecções virou três testes: a janela em rascunho, o filtro aplicado com a busca, e a
    técnica do MITRE com o "Limpar filtros". O terceiro já abre com a severidade na URL.
- **Arquivos:**
  - `apps/api/src/agents/agents-sync.ts`;
  - `apps/api/src/cases/triage-ops-job.ts`;
  - `apps/api/test/agents.test.ts`;
  - `apps/api/test/triage-ops-job.test.ts`;
  - `apps/web/src/pages/detections-page.test.tsx`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança de rota.
- **Testes:**
  - os da tela Detecções rodaram localmente (73 de 73);
  - os da API com banco rodam no CI do PR.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔ (a opção nova só restringe o que a tarefa apaga; sem ela, o comportamento do nó é o mesmo).
