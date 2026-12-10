# Subdomínio público no cadastro, com o botão "Gerar" (10/12/2026)

- **Por quê:** a segunda parte do subdomínio público (a primeira, em `2026-12-10-subdominio-publico.md`). Um cliente novo
  já nasce com um endereço que não revela o nome dele, e quem troca o endereço de um cliente no ar tem um rótulo livre
  sem sortear à mão.
- **O que mudou:**
  - **O sorteio:** `tenants/public-subdomain.ts` gera 8 caracteres (uma letra e sete letras ou dígitos) com o
    `randomInt` do `node:crypto`. Sem traço: cabe na regra do subdomínio do plano de controle, no `isTenantSlug` do
    painel e na função da CloudFront.
  - **A sugestão:** `GET /v1/admin/tenants/public-subdomain/suggestion`, só o responsável. O rótulo vem conferido
    contra os nomes reservados, os rótulos da Verax na configuração e o registro `slugs/{rótulo}`, com até 10 sorteios
    (depois, 503 `suggestion_unavailable`). Não reserva o nome.
  - **O cadastro:** `POST /v1/admin/tenants` aceita `publicSubdomain`. Ausente ou igual ao slug, o endereço é o slug.
    - O de outro cliente ou reservado volta como 409 `public_subdomain_unavailable` no campo `publicSubdomain`, com
      "Gere outro".
    - O nome tomado por outro cadastro entre a conferência e a transação volta com o mesmo 409: o registro recusa na
      transação.
    - A repetição da mesma chave confere também o subdomínio.
  - **O console:**
    - o cadastro ganhou o campo **Subdomínio público** com o **Gerar**; o erro de nome tomado sai quando se gera outro;
    - o campo do slug virou "Slug (id interno)", e a revisão mostra o subdomínio público;
    - o **Registrar subdomínio público…** do detalhe também tem o **Gerar**. Ele só preenche o campo: nada é gravado até
      a confirmação.
- **Arquivos:** `apps/control-plane/src/tenants/public-subdomain.ts`, `src/admin/admin-tenants.*`;
  `apps/console/src/features/tenants/` (`new-tenant-page.tsx`, `public-subdomain-field.tsx`, `public-address.tsx`),
  `src/lib/api*.ts`, `src/mocks/fake-tenants.ts`; `scripts/panel-cloudfront-function.test.mjs`;
  `docs/runbooks/subdominio-publico.md` e `docs/ARQUITETURA.md` ("Subdomínio público").
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:**
  - o sorteio: o formato em 2.000 sorteios, os extremos, nenhuma repetição em 5.000 com todas as letras e dígitos, o
    sorteio de novo quando o nome está ocupado e a desistência depois de 10;
  - o serviço (contrato em memória; Firestore e Postgres no CI): o cadastro com o rótulo, o registro tomado, a
    repetição e a chave com outro rótulo, a recusa (de outro cliente, reservado, tomado no meio do cadastro) e a
    sugestão (livre, sem repetir, 503 com o registro sempre ocupado);
  - a API (`test/admin-tenants.test.ts`): a sugestão só com a sessão do responsável e o cadastro pelo HTTP;
  - a função da CloudFront: 600 rótulos sorteados vão para `/sites/<rótulo>/`, com a CSP da API deles;
  - o console: o **Gerar** no cadastro e no registro, o nome tomado com o erro no campo e o cliente criado com o rótulo
    novo.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** no console, **Novo cliente**: **Gerar** duas vezes (dois rótulos diferentes), cadastrar e conferir o
  endereço no detalhe; no detalhe de um cliente, **Registrar subdomínio público…** → **Gerar**, sem confirmar (nada
  muda).
- **Riscos e pendências:** na AWS, a instalação de um cliente novo continua à mão (o SSM, a pasta do painel, o DNS e o
  túnel com o subdomínio público). O roteiro está em `docs/runbooks/subdominio-publico.md`, "Cliente novo".
