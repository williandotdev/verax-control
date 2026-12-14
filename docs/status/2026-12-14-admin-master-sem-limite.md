# Admin master sem limite de tempo no nó do cliente (14/12/2026)

- **Por quê:** o responsável clicou em "Entrar como Admin master" e o painel do cliente recusou: "Seu login no Admin
  master tem mais de 15 minutos". Ele quer entrar direto. Entre as opções (pedir só o código do aplicativo, o login
  completo automático ou nenhum limite), escolheu **sem limite de tempo**.
- **O que mudou:**
  - **Sem idade máxima:** o nó de um cliente deixa de exigir que o login no console (`auth_time`) tenha no máximo 15
    minutos. Enquanto a sessão do console estiver aberta (até 12 h), o botão entra direto.
  - **O que continua igual:**
    - o token só passa com a senha e o código do aplicativo do console (`amr` com `pwd` e `otp`);
    - o token vale no máximo 5 minutos, com `nonce`, `state`, PKCE e `jti` de uso único;
    - o cliente vê cada acesso na auditoria (`auth.sso_login`).
  - **Recusa:** passa a ser sempre a mesma (`?sso=recusado`). O painel ainda trata o `?sso=reentrar` do nó que não foi
    atualizado.
- **Risco aceito pelo responsável:** quem usar o computador com o console aberto entra em qualquer cliente com a
  entrada única ligada, sem digitar o código.
- **Arquivos:** `apps/api/src/auth/sso/sso-plugin.ts`, `apps/api/test/sso-dedicated-customer-node.test.ts` e
  `docs/ARQUITETURA.md`. O `verifyIdToken` mantém a opção `maxAuthAgeSeconds`, que nenhum nó usa agora.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:**
  - os de unidade da entrada única (15) passam;
  - o do nó do cliente (banco, no CI) entra com o login de 16 minutos e de 11 horas, sem nenhuma recusa na auditoria.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
  (risco aceito acima)
- **Compatibilidade:** vale no nó que receber a versão nova do nó (a API). O console não muda.
