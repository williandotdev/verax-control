# Subdomínio público separado do slug: o campo, os endereços e o registro pelo console (10/12/2026)

- **Por quê:** o slug costuma ter o nome do cliente e aparece no endereço do painel, da API e no remetente dos e-mails
  do nó. O responsável já trocou à mão, na AWS, o endereço de um cliente no ar; faltava o plano de controle saber o
  rótulo novo (o **Entrar no painel** do console e a rodada da frota ainda iam ao endereço do slug).
- **O que mudou:**
  - **O campo:** `tenants/{id}.publicSubdomain` (opcional) e `previousPublicSubdomains` (até 20, com a data e quem
    trocou). Sem o campo, o endereço é o slug (`publicSubdomainOf`): nada muda para os clientes de antes. Na célula, o
    schema recusa o campo (o endereço lá é o slug).
  - **Os endereços pelo subdomínio:** `tenantUrls` e `tenantHosts` recebem o rótulo, e todo ponto que montava endereço
    pelo slug passa `publicSubdomainOf(tenant)`: o console (lista, detalhe e **Entrar no painel**), a frota (a API
    conferida e o painel publicado; na AWS, a etiqueta da EC2 continua o slug e o plano troca pelo subdomínio do
    registro), a volta do Cloudflare por OAuth (o cliente achado pelo rótulo), o provisionamento, a exclusão (o DNS e o
    domínio do site de todos os rótulos do cliente), o primeiro acesso, ligar e parar o nó, a página de status e a
    revelação.
  - **Unicidade:** o subdomínio ocupa `slugs/{rótulo}`, o mesmo registro dos slugs, na transação que grava o cliente; a
    API recusa ainda o nome reservado e os rótulos da Verax que a configuração cita. Um rótulo nunca é solto.
  - **Registrar o de um cliente existente:** `POST /v1/admin/tenants/:id/public-subdomain` e, no detalhe do console, o
    quadro **Endereço público** (subdomínio, painel e API com o botão de copiar, e os anteriores) com **Registrar
    subdomínio público…**: confirmação pelo slug, só o responsável, auditado (`tenant.public_subdomain_changed`, de e
    para; a recusa, `tenant.public_subdomain_refused`). **Só registra** e é idempotente: o mesmo rótulo de novo
    responde "Nada mudou", então funciona com a infraestrutura já trocada. O aviso lista o que fica à mão (DNS, túnel,
    pasta do painel, `WEB_ORIGIN`/`API_ORIGIN`/`MAIL_FROM` do nó, `SSO_REDIRECT_URIS`) e que o endereço antigo deixa de
    funcionar.
  - **A lista do console** ganhou a coluna "Endereço público" (os três com o botão de copiar) e a busca pelo
    subdomínio; o detalhe mostra o slug como "Slug (id interno)". A confirmação das operações diz "Digite o slug".
- **Arquivos:** `apps/control-plane/src/tenants/` (schema e store), `src/access/tenant-urls.ts`,
  `src/admin/admin-tenants.*`, `src/fleet/`, `src/cloudflare-oauth/cloudflare-callback.controller.ts`,
  `src/provisioning/provisioning-steps.ts`, `src/lifecycle/`; `apps/console/src/features/tenants/`
  (`public-address.tsx`, `copy-value.tsx`), `src/lib/api*.ts`, `src/mocks/fake-tenants.ts`;
  `docs/runbooks/subdominio-publico.md` (novo) e `docs/ARQUITETURA.md` ("Subdomínio público").
- **Dependências novas:** nenhuma. **Migration:** nenhuma (o campo é do documento do cliente).
- **Testes:**
  - o contrato do store (memória; Firestore e Postgres no CI): o registro do rótulo no cadastro, o registro
    idempotente com a auditoria, a recusa do rótulo de outro cliente (o de agora e o anterior), a volta ao próprio slug
    e dois registros ao mesmo tempo (um só ganha);
  - a API do console (`test/admin-tenants.test.ts`): registrar, repetir, voltar ao slug, a lista e o detalhe, o
    **Entrar** pela API do subdomínio, as recusas (confirmação, formato, reservado, de outro cliente, excluído) e a
    auditoria; o contrato de tipos com o console;
  - `tenant-urls.test.ts` (os rótulos conhecidos), o schema, a frota (`fleet-plan`, `aws-fleet-cloud`,
    `fleet.service`), a volta do Cloudflare pelo subdomínio e a exclusão do DNS do subdomínio de agora e do slug de
    antes (`test/lifecycle-worker.test.ts`);
  - o console (`public-address.test.tsx`): a lista com os endereços e o copiar, a busca pelo subdomínio, o detalhe com
    os anteriores, o registro com o aviso e a confirmação, e o rótulo de outro cliente recusado no campo.
  - control-plane 1.282 passaram (Firestore e Postgres pulados aqui, sem emulador; rodam no CI), console 157; tipos e
    lint sem aviso.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** no console, o detalhe de um cliente fictício: **Registrar subdomínio público…** com um rótulo novo, o
  aviso, a confirmação pelo slug, o quadro com o endereço novo e o anterior; registrar o mesmo de novo ("Nada mudou");
  o **Entrar no painel** da lista com o retorno do subdomínio em `SSO_REDIRECT_URIS`.
- **Riscos e pendências:**
  - Nada sai do plano de controle: na AWS, o DNS, o túnel, a pasta do painel e o SSM do nó continuam à mão
    (`docs/runbooks/subdominio-publico.md`). Entre a troca à mão e o registro, a frota iria ao endereço antigo.
  - O nome das rodadas da frota no console continua o slug (só o responsável vê).
  - Fica para o PR seguinte: o subdomínio no cadastro de um cliente novo, com o botão **Gerar** (sorteio no servidor,
    sem repetir) e o teste da função da CloudFront com rótulos sorteados.
