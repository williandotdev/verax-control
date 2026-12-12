# "Entrar como Admin master" em cada cliente da lista do console (11/12/2026)

- **Por quê:** o responsável quer entrar no painel de qualquer cliente direto da lista de clientes, como Admin master.
  O "Entrar" que já existia era um link pequeno, debaixo do nome, e sumia quando a entrada única do cliente não estava
  ligada: na lista, não dava para ver que ele existia.
- **O que mudou:**
  - **Botão em toda linha:** cada cliente tem o botão "Entrar como Admin master", debaixo do nome. Ele abre a entrada
    única numa aba nova, pelo mesmo endereço de antes (`<API do cliente>/v1/auth/sso/start`). O nó do cliente começa o
    login e volta ao console, que emite o código com a sessão do responsável. Quem entra é o suporte da Verax daquele
    nó, e o cliente vê o acesso na auditoria.
  - **Entrada única não ligada:** quando o console não aceita o retorno do cliente (fora do `SSO_REDIRECT_URIS`), o
    botão aparece desligado, com o motivo "Entrada única não ligada neste cliente.".
  - O endereço sai do subdomínio público (#333). Um cliente com o subdomínio trocado só ganha o botão ligado depois de o
    subdomínio novo ser registrado no console.
- **Arquivos:** `apps/console/src/features/tenants/tenant-list-page.tsx`, `apps/console/src/mocks/fake-tenants.ts`
  (a demonstração dá a entrada única ao cliente ativo na infraestrutura da Verax) e
  `apps/console/src/features/tenants/tenants.test.tsx`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** os de clientes do console (25, com o novo: o botão ligado abre o `sso/start` numa aba nova, sem
  `opener`; o desligado tem o motivo como descrição), os tipos e o lint.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Compatibilidade:** só o console; a API do plano de controle não muda. Chega ao ar no deploy do plano de controle.
- **Teste manual:** em Clientes, conferir o botão em cada linha e entrar num cliente com a entrada única ligada.
