# O arquivo da pilha no nó na AWS: o papel do nó e o ExternalId chegam ao painel (10/12/2026)

- **Por quê:** num nó na AWS (`NODE_PLATFORM=aws`), "Atualize a pilha" deixava o botão "Baixar o arquivo da pilha"
  desligado com o aviso "Este ambiente ainda não informa o ID da conta de serviço dele". O preenchimento do modelo 4
  (`packages/shared/src/aws-reader.ts`) já aceitava o papel do nó com o ExternalId, mas a API nunca os mandava: a conta
  AWS só levava a conta de serviço do Google, que o nó na AWS não tem. Acontecia nos dois nós que já rodam na AWS.
- **O que mudou:**
  - A API: no nó na AWS, a conta AWS sai com `nodeRoleArn` e `externalId` (do `AWS_NODE_ROLE_ARN` e do
    `AWS_READER_EXTERNAL_ID` do `node.conf`, que o `start.sh` já passava à API). Na GCP, na VM própria e no nó de antes,
    os campos nem vêm, e o painel segue como antes. O `CloudAccount` ganha os dois como opcionais, no formato do
    template.
  - O painel: o arquivo preenchido ("Conectar com AWS", "Baixar o arquivo de novo", "Atualize a pilha" e o log do ALB),
    o comando da CLI e a alternativa manual levam o papel do nó e o ExternalId no lugar da conta de serviço e do
    audience. Em "Atualize a pilha", o passo dos parâmetros lista também o papel, o ExternalId e o IP de saída do nó (o
    console mantém o valor anterior de cada parâmetro, e a pilha feita com o nó na GCP os tem vazios ou com outro IP).
  - O aviso de identidade ausente continua, só quando não há identidade nenhuma, e não fala mais de conta de serviço:
    "Este ambiente ainda não informa a identidade dele, que vai na pilha." O painel não distingue o nó na AWS de antes
    dos campos do nó na GCP.
  - **Isolamento:** o ExternalId é o do nó, nunca a coluna `externalId` do conector antigo. Sai só nas respostas das
    contas do cliente da sessão; o nó na AWS é sempre dedicado, e na célula a API não o manda. Na trilha e no log, a
    chave `externalId` já era ocultada pela limpeza (`sanitize.ts`); os testes conferem.
  - **IP de saída:** vem do `config/egress-ips` do SSM (`NODE_EGRESS_IPS`), pelo mesmo caminho de antes. Sem ele, o
    arquivo não sai e a tela pede o IP à Verax.
- **Arquivos:** `packages/shared/src/cloud-accounts.ts`; `apps/api/src/cloud-accounts/cloud-account-data.ts` e
  `cloud-accounts.service.ts`; `apps/web/src/features/admin/aws-connect.ts`, `aws-connect-panel.tsx`,
  `aws-stack-status.tsx` e `aws-onboarding-labels.ts`; os testes; `docs/ARQUITETURA.md` (o modelo 4 e o arquivo
  preenchido).
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** shared (o contrato aceita os dois campos, opcionais, no mesmo formato dos validadores da pilha); API
  unitário novo (`cloud-account-data.test.ts`: a conta no nó na AWS e fora dele, a trilha e o log sem o ExternalId) e de
  banco, só no CI (`aws-connect-no-na-aws.test.ts`: a API com `NODE_PLATFORM=aws`, as respostas, o "Conectar", outro
  cliente, a coluna antiga, a trilha e o log; `aws-connect.test.ts`: o nó na GCP sem os campos); web
  (`aws-connect.test.ts`, `aws-onboarding-section.test.tsx`, `admin-pages.test.tsx` e `aws-onboarding-labels.test.ts`).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ (os de banco no CI) · lint ✔ · tipos ✔ · dependências ✔ ·
  regras de segurança ✔ (valores fictícios: contas e IP de documentação)
- **Teste manual:** depois de publicar a versão do nó e atualizar os dois nós na AWS, abrir a conta AWS de cada um em
  "Conexão e pilha": "Baixar o arquivo da pilha" ligado, sem aviso; o arquivo e o comando com o `NodeRoleArn` e o
  `ExternalId` do nó.
- **Riscos e pendências:**
  - O painel novo com o nó de antes mostra o aviso neutro até o nó ser atualizado (a API de antes não manda os campos).
  - Conferir que o SSM de cada nó na AWS tem o `config/egress-ips`; sem ele, o aviso passa a ser o do IP.
  - O texto do erro `trust_denied` (`labels.ts`) ainda fala da conta de serviço e do audience do Google; no nó na AWS,
    o que conferir é o papel do nó, o ExternalId e o IP. Fica para outra entrega.
