# Revisão de acessos: "remover" vira ação de correção (08/12/2026)

- **Por quê:** a revisão trimestral de acessos (#304) registrava "remover" sem levar a decisão ao plano de correções
  (#296), e a pendência ficou anotada na entrada da revisão.
- **O que mudou:** ao concluir a revisão, cada identidade marcada "remover" vira uma ação no plano de correções, na
  mesma transação: título "Remover acesso: {nome}", origem "Revisão de acessos" (id da identidade), prioridade alta para
  a root da AWS e para quem recebeu administrador ou IAM total (média nas demais), prazo de 30 dias (dia de Brasília),
  mês do plano no mês do prazo, sem responsável e com o administrador que concluiu como autor. O histórico da ação ganha
  o evento "criou" e a trilha de auditoria, um `remediation_action.create` por ação; o `access_review.complete` lista
  os ids. A tela "Acessos" avisa no texto de apoio e na confirmação da conclusão.
- **API:** contrato sem mudança (`POST /v1/access-reviews/:id/complete` responde igual). Desenho em
  `docs/ARQUITETURA.md`, "Revisão trimestral dos acessos privilegiados".
- **Arquivos:** `apps/api/src/access-reviews/removal-actions.ts` (novo), `access-reviews.service.ts`,
  `apps/api/src/remediation/remediation.service.ts` (exporta `trackedFields`), `apps/web/src/pages/access-review-page.tsx`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** unidade (`removal-actions.test.ts`: campos, prazo no dia de Brasília, prioridade, cortes nos limites,
  gravação da ação e do evento) e teste de banco (`test/access-reviews.test.ts`: ações e eventos depois da conclusão,
  registros na trilha da mesma requisição, plano pela API, nada duplicado no segundo "concluir", nada no cliente B).
  O teste de banco roda só no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔ (escopo do cliente, autor da sessão, nada na conta do cliente)
- **Teste manual:** em "Acessos", marcar uma identidade "remover", concluir e conferir em "Correções" a ação "Remover
  acesso: …" com origem "Revisão de acessos" e prazo de 30 dias.
- **Riscos e pendências:** o prazo de 30 dias e a regra de prioridade são escolhas do produto (ver o PR); a ação não
  fecha sozinha quando o acesso some da próxima foto.
