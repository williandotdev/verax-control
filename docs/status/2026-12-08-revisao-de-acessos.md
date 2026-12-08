# Revisão trimestral dos acessos privilegiados ⚠️ migration nova (08/12/2026)

- **Por quê:** promessa do playbook comercial ("a cada trimestre: revisão dos acessos privilegiados") que o produto
  ainda não tinha.
- **O que mudou:** tela "Acessos" (`/acessos`, grupo Gestão) e módulo `apps/api/src/access-reviews/`. Uma campanha
  por vez: no início, a foto das identidades privilegiadas; o administrador do cliente marca "manter" (com
  justificativa curta) ou "remover"; ao concluir, ficam quem concluiu e quando, e a próxima vence em 90 dias (aviso
  "Revisão vencida" e lembrete na tela). A Verax (`admin_verax`) acompanha só lendo. O produto só lê: "remover" é a
  decisão registrada, nunca uma ação na conta do cliente. Desenho e fontes em `docs/ARQUITETURA.md`, "Revisão trimestral
  dos acessos privilegiados".
- **Fontes da foto:** root de cada conta AWS e usuários IAM com risco (retrato do inventário), uso da root (alertas do
  CloudTrail da root, 90 dias), administrador ou IAM total concedido (alteração reduzida dos alertas do CloudTrail, 365
  dias), administrador concedido na Cloudflare (auditoria, 365 dias) e administradores do painel (`admin_cliente`).
- **Lacunas de dado (para a revisão do responsável):** o papel de leitura não lê as políticas do IAM nem o relatório de
  credenciais, e os membros da Cloudflare não são listados. Ficam registradas em cada revisão e na tela. Fechá-las pede
  permissão nova no template do conector (`iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`,
  `iam:ListGroupsForUser`, `iam:ListRoles`, `iam:ListAttachedRolePolicies` ou `iam:GetAccountAuthorizationDetails`;
  `iam:GenerateCredentialReport` e `iam:GetCredentialReport`); não mexi em IAM nem CloudFormation.
- **API:** `GET /v1/access-reviews/status` (também para o relatório executivo mensal), `GET /v1/access-reviews`,
  `GET /v1/access-reviews/:id`, `POST /v1/access-reviews`, `PATCH /v1/access-reviews/:id/items/:itemId`,
  `POST /v1/access-reviews/:id/complete`. Ler: `users:read`; escrever: `users:write` e só `admin_cliente` (403 para o
  resto). Sem permissão nova no `/v1/me`.
- **Arquivos:** `apps/api/src/access-reviews/`, `packages/shared/src/access-reviews.ts`, `apps/web/src/pages/access-review-page.tsx`,
  `apps/web/src/features/access-review/` e `apps/web/src/mocks/access-reviews-handlers.ts`.
- **Dependências novas:** nenhuma. **Migration:** `20261208015508_access_reviews` (só acrescenta: `AccessReview` e `AccessReviewItem`, CHECKs e índice
  parcial único de uma em andamento por cliente).
- **Modo demonstração:** uma revisão concluída há 100 dias (vencida) e uma em andamento, com identidades fictícias.
- **Testes:** unidade das fontes (`privileged-identities.test.ts`), teste de banco (`test/access-reviews.test.ts`:
  isolamento entre clientes, papéis, fluxo completo com auditoria, vencimento, CHECKs), testes da tela e e2e
  `acessos.mock.spec.ts` (axe nos dois temas, 1280 e 360 px).
- **Definição de pronto:** critérios de aceite ✔ (sem a ligação com o plano de correções, ver abaixo) · testes ✔ · lint
  ✔ · tipos ✔ · dependências n/a · regras de segurança ✔
- **Teste manual:** num cliente com conta AWS, iniciar a revisão em "Acessos", conferir a foto (root, usuários IAM com
  risco, administradores do painel), decidir e concluir; com a Verax, conferir que só lê.
- **Riscos e pendências:** a ligação "remover" → ação de correção depende do PR do plano de correções.
