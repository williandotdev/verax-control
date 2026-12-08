# Incidente: comentários, histórico e observação obrigatória ao concluir ⚠️ altera o banco (migration) (08/12/2026)

- **Por quê:** pedido de 08/12/2026: poder comentar e ver o histórico ao tratar um incidente, e, ao concluir, pedir
  sempre uma observação.
- **O que mudou:**
  - **Histórico** no detalhe do incidente, do mais antigo ao mais recente, cada item com quem fez e quando: confirmação
    (com quantos alertas e o responsável), mudança de status, troca de responsável, orientação da Verax, alertas
    adicionados ou removidos (inclusive pela triagem em massa e ao desfazê-la), comentário, conclusão e reabertura.
  - **Comentário:** texto livre (até 2.000 caracteres), para quem opera no incidente aberto ou em análise. No resolvido,
    a seção diz "Para comentar, reabra o incidente." Quem só lê vê o histórico sem o formulário.
  - **Concluir pede a observação:** escolher "Resolvido" no status (ou o botão "Concluir incidente") abre uma janela com
    a "Observação (obrigatória)". O botão de confirmar fica desligado enquanto ela estiver vazia. A observação vai para
    o histórico e aparece no tratamento do incidente resolvido ("Concluído em … por …").
  - **A regra vale na API:** `PATCH /v1/incidents/:id` com `status: 'resolved'` sem `note` (ou só com espaços) responde
    400 com o código `RESOLUTION_NOTE_REQUIRED` e não muda nada. `note` só acompanha a conclusão; em outro pedido, 400.
    O banco também recusa o evento de conclusão sem observação, exceto o da triagem em massa (ver abaixo).
  - **Rotas novas:** `GET /v1/incidents/:id/history` (`incidents:read`) e `POST /v1/incidents/:id/comments`
    (`incidents:write`, 409 `INCIDENT_RESOLVED` no resolvido). Sem permissão nova, e nenhuma resposta de antes ganhou
    campo.
  - **Incidentes de antes:** o histórico mostra só o que dá para tirar do próprio incidente, marcado como "antes do
    histórico": a confirmação (data e quem confirmou), a orientação registrada e a conclusão sem observação. Nada é
    inventado.
  - **Triagem em massa:** o lote que adiciona ou tira alertas de um incidente grava um evento por lote com a contagem.
    Desfazer o lote que abriu o incidente o conclui sem observação ("ao desfazer a triagem em massa"), em nome de quem
    pediu o lote.
  - **Retenção:** o incidente com evento recente no histórico não expira; os eventos saem junto com o incidente.
- **Arquivos:** `packages/shared/src/incident-history.ts` e `incidents.ts` (contrato e montagem do histórico);
  `apps/api/src/incidents/` (`incident-events.ts`, `incident-history.service.ts`, `incidents.service.ts`,
  `incidents.controller.ts`); `apps/api/src/cases/triage-engine.ts`; `apps/api/src/retention/retention-job.ts`;
  `apps/web/src/features/incidents/incident-history.tsx` e `incident-detail.tsx`; o mock em
  `apps/web/src/mocks/incidents-handlers.ts`.
- **Dependências novas:** nenhuma. **Migration:** `20261209190000_incident_history`, só aditiva: a tabela
  `IncidentEvent` (por cliente, com chave composta `(incidentId, tenantId)` para o evento nunca apontar para incidente
  de outro cliente, e `CHECK` dos tipos, do comentário não vazio e da conclusão com observação) e o índice único
  `(id, tenantId)` em `Incident`. `IncidentEvent` entrou em `TENANT_SCOPED_MODELS`.
- **Diferença de versão (painel × nó):**
  - Painel novo com nó de antes: a rota do histórico dá 404, a seção avisa que ele chega com a atualização do servidor
    do cliente, e "Concluir incidente" fica desligado (o nó de antes recusaria a `note` com 400).
  - Painel de antes com nó novo: concluir sem observação recebe 400 `RESOLUTION_NOTE_REQUIRED` até a aba ser recarregada.
- **Testes:**
  - Local: `tsc` da API, da web e do shared ✔; eslint e prettier nos arquivos mudados ✔; testes do shared ✔ (contrato
    e montagem do histórico); vitest da web ✔ (histórico, comentário, janela de conclusão com o botão desligado,
    observação no tratamento, quem só lê, nó de antes).
  - CI (banco): `apps/api/test/incident-history.test.ts` (observação obrigatória e limites, sequência completa do
    histórico, comentário e 409 no resolvido, incidente de antes, triagem em massa, `CHECK` e chave composta no banco,
    isolamento entre os clientes A e B) e os testes de incidente de antes, agora com a observação ao concluir.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** abrir um incidente em análise, comentar, concluir pela janela (o botão só liga com a observação) e
  conferir a observação no histórico e no tratamento; reabrir e ver o comentário liberado de novo.
- **Riscos e pendências:**
  - O nome de quem fez fica gravado no evento (a pessoa removida continua com o nome).
  - O histórico não tem trava no banco contra alteração; só a API escreve nele e ela só acrescenta.
  - A triagem em massa da demonstração (mock) não grava eventos; o histórico ali mostra o que dá para tirar do
    incidente.
