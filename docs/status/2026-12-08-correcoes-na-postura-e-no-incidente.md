# Correções e aceite de risco no achado da postura e no incidente (08/12/2026)

- **Por quê:** a segunda parte do plano de correções (a primeira está em `2026-12-08-plano-de-correcoes.md`). A Verax
  cria a correção de onde o problema aparece, e o cliente aceita o risco no próprio achado.
- **O que mudou:**
  - O detalhe do achado da postura e o do incidente ganharam a seção **Correções**, com as ações daquela origem
    (status e prazo, com link para Correções) e o "Criar correção" para a Verax, já com a origem ligada.
  - No achado da postura, o `admin_cliente` aceita o risco (justificativa e validade de 1 a 12 meses, 6 por padrão) e
    pode revogar o aceite. Os outros papéis veem "Aceito até …", a justificativa e quem aceitou.
  - A linha do achado aceito mostra "Aceito até …". O cartão da conta mostra "N pendentes e M riscos aceitos".
  - A rota nova `GET /v1/risk-acceptances/posture` devolve, na última varredura de cada conta, quantos achados
    reprovaram e quantos estão aceitos, e o aceite de cada um pela chave. Num nó de antes, ela responde 404 e a tela
    segue sem aceites.
  - A nota da postura não muda: o aceite não corrige o recurso.
- **Arquivos:** `apps/api/src/remediation/posture-acceptances.*`,
  `apps/web/src/features/remediation/{origin-remediations,risk-accept}.tsx`, `apps/web/src/pages/posture-page.tsx`,
  `apps/web/src/features/incidents/incident-detail.tsx`, `apps/web/e2e/correcoes.mock.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:**
  - `apps/web/e2e/correcoes.mock.spec.ts`: a lista, os 12 meses e o risco aceito nos dois temas, a 1280 e a 360 px, com
    axe e sem rolagem de lado; o analista atualiza a dele; a Verax cria a correção na tela, no achado e no incidente;
    o administrador aceita o risco no achado; leitura só vê.
  - `/correcoes` entrou nas listas do `pages.mock.spec.ts` e do `mock-coverage.mock.spec.ts`.
  - `apps/api/test/remediation.test.ts` (banco, no CI): os aceites da postura contam só na última varredura e só os do
    próprio cliente.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔
- **Teste manual:** no `dev:mock`, abrir um achado em Postura cloud como administrador do cliente e aceitar o risco;
  como Verax, criar a correção a partir do achado e do incidente.
