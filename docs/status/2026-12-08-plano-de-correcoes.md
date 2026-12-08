# Plano de correções, plano de 12 meses e aceite de risco: esquema, API e tela (08/12/2026) ⚠️ migration nova

- **Por quê:** o playbook comercial promete o plano de correções todo mês, com responsável e prazo, o plano de segurança
  de 12 meses e que o cliente decide quais riscos aceita. A aplicação não tinha nada disso.
- **O que mudou:** três tabelas novas (`RemediationAction`, `RemediationEvent`, `RiskAcceptance`), o módulo
  `apps/api/src/remediation/` com as rotas `/v1/remediation-actions` (lista, detalhe com histórico, criar, planejar,
  responsável, status, responsáveis possíveis), `/v1/remediation-plan` (12 meses), `/v1/remediation-summary` (resumo do
  mês) e `/v1/risk-acceptances` (lista, aceitar, revogar). Contrato em `packages/shared/src/remediation.ts`; quem faz o
  quê em `REMEDIATION_ROLES` (`permissions.ts`). Tela **Correções** no grupo novo "Gestão" do menu, com "Lista",
  "12 meses", o detalhe com o histórico e os riscos aceitos; o modo mock tem o plano da Alfa.
- **Papéis:** a Verax cria, prioriza, dá o prazo e cancela; o `admin_cliente` define o responsável, muda o status e aceita
  ou revoga risco; o `analista_cliente` muda o status das dele (menos cancelar); `leitura` só vê. Sem permissão nova
  no `/v1/me`: as rotas pedem `posture:read` e o service confere o papel (403 auditado como recusa).
- **Migration:** `20261208021500_remediation_plan`, só acrescenta (4 tipos, 3 tabelas, índices, chaves e CHECKs), numa
  transação. O `aws-onboarding-migration.test.ts` a acha pela pasta (#288).
- **Dependências novas:** nenhuma.
- **Testes:** `packages/shared/src/remediation.test.ts` e `apps/api/src/remediation/remediation-rules.test.ts` (sem
  banco, locais), `apps/api/test/remediation.test.ts` (banco, no CI: isolamento entre clientes, papéis, auditoria,
  histórico, atraso, plano, aceite e resumo) e `apps/web/src/pages/remediation-page.test.tsx`.
- **Definição de pronto:** critérios de aceite da primeira parte ✔ · testes ✔ (sem banco local, banco no CI) · lint ✔ ·
  tipos ✔ · dependências n/a · regras de segurança ✔
- **Teste manual:** no `dev:mock`, abrir Correções como Verax (criar), como administrador (responsável e status) e como
  analista ("Só as minhas" e o status).
- **Próximos PRs:** o botão "Criar correção" no achado da postura e no incidente, o "Aceitar risco" no achado da postura
  com o "aceito até …" e a contagem de pendências sem os aceitos, e os testes de navegador da tela.
