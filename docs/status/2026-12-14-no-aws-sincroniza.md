# Nó na AWS sincroniza com o plano de controle ⚠️ altera a autenticação do nó e `infra/` (14/12/2026)

- **Por quê:** o nó gerenciado na AWS não tinha identidade para o plano de controle, então o console não o via, não
  cadastrava fontes nem pedia usuários, e a IA nos casos de uso (o chat e a triagem) não chegava a ele.
- **O que mudou:**
  - O nó na AWS (`NODE_PLATFORM=aws`, modo cliente) sincroniza com a identidade do papel da instância
    (`aws_identity`). O worker assina um `sts:GetCallerIdentity` com a credencial temporária da EC2 e o audience da
    rota, e manda só a assinatura. O cp-worker a manda à STS e aceita só a conta Servidores (`NODE_SYNC_AWS_ACCOUNT_ID`)
    e o papel `verax-node-<slug>` de um cliente na infraestrutura da Verax.
  - No console, a plataforma do nó gerenciado sai da identidade da última sincronização aceita (`aws_identity` é
    `aws`). No nó na AWS, não aparece a pilha do papel com o token do Google, porque a AWS do cliente é lida pelo papel
    da instância. Projetos da GCP entram pela chave colada, e usuários e credenciais são cifrados para o cofre do nó.
  - Ficam fora a contribuição do nó na AWS para a inteligência compartilhada (ele só recebe a lista) e o Cloudflare por
    OAuth.
- **Arquivos:**
  - `packages/shared/src/node-sync-aws.ts`, o contrato;
  - `apps/api/src/aws/node-sync-identity.ts` e `apps/api/src/control-plane-sync/`, o nó;
  - `apps/control-plane/src/node-sync/` (`aws-node-identity.ts`, a rota `/internal/node-sync/aws`) e
    `apps/control-plane/src/admin/`, o plano de controle e o console;
  - `infra/node/bin/start.sh`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:**
  - shared: 1052 ✔;
  - API, unidade: 3604 ✔ (os de banco rodam no CI);
  - plano de controle: 128 arquivos ✔, inclusive o verificador, a rota da AWS e o console com o nó na AWS;
  - console: 164 ✔.
  - O `aws-node-test.sh` roda no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** depois do parâmetro `/verax-cp/worker/NODE_SYNC_AWS_ACCOUNT_ID` e da versão nova do nó, abrir no
  console o cliente na AWS e conferir:
  - a plataforma "AWS";
  - a última sincronização há menos de 5 min;
  - o cofre pronto;
  - antes de promover a versão, as fontes e os usuários pedidos para esse cliente: na primeira sincronização, o plano
    de controle manda o que estiver lá.
- **Ordem:**
  1. Mesclar; o plano de controle sobe sozinho.
  2. Gravar o parâmetro no SSM e rodar o `deploy.sh` de novo.
  3. Lançar a versão do nó e fazer a rodada na frota.

  O nó de antes não sincroniza. O plano de controle de antes recusa o `vxaws1.` com 401, sem efeito no nó.
