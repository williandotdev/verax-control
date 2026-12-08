# Leitura da conta AWS inteira (modelo 6 da pilha), com "Remover da leitura" no painel ⚠️ altera IAM e `infra/` (04/12/2026)

- **Por quê:** decisão do responsável de 04/12/2026 ("liberei a conta, tem que ler a conta toda, e tem um botão para
  remover se eu quiser; tudo dentro da Verax, sem rodar comando na AWS do cliente"). Num cliente piloto, os 66 grupos do
  CloudWatch Logs descobertos ficaram sem permissão (só eram lidos com a etiqueta `verax-control = leitura`), entre eles
  o do log do WAF e os da API.
- **Pilha (modelo 6):** `ReadTaggedLogGroups` vira `ReadLogGroups`; a declaração `LerGruposDeLog` lê todo grupo desta
  conta, sem etiqueta (`DescribeLogStreams`, `FilterLogEvents`, `GetLogEvents`, `StartQuery` e `GetQueryResults`), e a
  `PararConsulta` dá o `StopQuery` em `*` (a ação não tem recurso no IAM). O `logs:Unmask` e toda escrita nos logs
  seguem negados (regra nova do cfn-guard, `logs_sem_unmask_nem_escrita`). A etiqueta do papel passa a `6`, e o usuário
  de leitura da VM própria ganha as mesmas declarações. O cliente atualiza a pilha uma vez ("Atualize a pilha").
- **Leitura por padrão:** a descoberta põe na leitura, a partir do dia, a fonte que o papel lê, a menos que um motivo
  a ponha de fora (`awsSourceDefaultOutReason`, mostrado no painel): ruído (métricas e saída de build), repetição de
  outra leitura (o export do GuardDuty coberto pela API, o bucket do cadastro manual e o grupo com a cópia de uma trilha
  lida pelo bucket, nota nova `covered_by_trail`), o balanceador (pede a estimativa), o grupo pesado sem o leitor de
  passagem da categoria e o que o Wazuh leria em volume alto (o log do WAF e os flow logs de bucket, e toda fonte
  `high_volume`). Vale também para a conhecida que ninguém decidiu ainda e para a que o "Tentar de novo" viu poder ser
  lida. A fonte que o cliente tirou não volta sozinha. Trilha `cloud_account.aws_source_read_by_default` (sistema);
  "Remover da leitura" e "Voltar a ler" são a revogação e a autorização de sempre, com a trilha de quem mudou. Tetos: 50
  grupos no Wazuh, 200 de passagem, 200 de bucket, ocupados pela ordem de valor para a segurança (a trilha antes do
  banco, o log do WAF antes das Lambdas), e não pela ordem alfabética; o que não cabe fica disponível, com o motivo na
  linha e um aviso na seção, e a trilha conta quantos.
- **Peso e roteamento:** cada grupo tem um peso pela categoria (`standard`, `heavy`, `noise`; categorias novas
  `containers` e `codebuild`). O `standard` (CloudTrail, bancos, EKS) vai para o `aws-cloudwatchlogs` do Wazuh. O pesado
  (WAF, VPC Flow Logs, API Gateway, Route 53, Lambda, Amplify, ECS e os de nome próprio) sai do Wazuh categoria a
  categoria, quando o leitor de passagem do worker a lê (`AWS_PASSTHROUGH_LOG_GROUP_CATEGORIES`, vazia nesta versão; o
  PR `feat/waf-de-passagem` acrescenta `waf`). Até lá, fica fora da leitura por padrão e, se o cliente o ligar, com o
  Wazuh, como antes: nenhum grupo que o Wazuh lê hoje fica sem leitor, e as regras dos logs das aplicações (100500 a 100504) e os decoders de sshd, sudo e PAM continuam valendo nele.
- **Migration:** `20261209170000_aws_source_note_covered_by_trail`, o CHECK da descoberta sai e volta igual, com a nota
  `covered_by_trail` a mais, numa transação. Nenhuma linha muda.
- **Painel:** "Remover da leitura" no lugar de "Revogar", "Ler" e "Voltar a ler" por fonte (com a confirmação na
  linha, que avisa do volume na fonte pesada), a marca "Lida por padrão" ("Lida de passagem" só na categoria que o
  leitor de passagem já lê), a aba "Fora da leitura" (antes "Para autorizar"), o estado "Nenhuma fonte na leitura", o
  motivo de cada fonte fora da leitura (com "fora pelo teto de leitura") e a autorização "Grupos do CloudWatch Logs da
  conta". Sai o comando da etiqueta: o `tag_missing` pede a pilha atualizada; no "Tentar de novo" com o `iam:GetRole`
  fora do ar, vale o modelo gravado na conta, e o grupo de uma conta no modelo 6 não vira `tag_missing`. Nomes novos na
  trilha de auditoria. A demonstração lê por padrão, na descoberta e no "Verificar de novo".
- **Arquivos:** `infra/cloudformation/` (template, exemplo em JSON, cfn-guard e casos, testes, README e o guia do nó);
  `packages/shared/src/aws-onboarding.ts`, `aws-reader.ts`, `read-keys.ts` e os testes; `apps/api/src/aws/discovery/`
  (catálogo, descoberta, sondagens, releitura, gravação e tarefa), `aws/wazuh-sources.ts`,
  `cloud-accounts/aws-onboarding.service.ts`, a migration e os testes (`test/aws-discovery.test.ts`,
  `test/aws-onboarding.test.ts`, `test/aws-onboarding-migration.test.ts`, `test/aws/discovery/discovery.test.ts`,
  `src/aws/wazuh-sources.test.ts`); `apps/web/src/features/admin/` (fontes, grupos, pilha,
  visão geral, conexão), `features/audit/labels.ts`, `features/tour/steps.ts`, os mocks e os testes, o e2e
  `aws-onboarding.mock.spec.ts`; `apps/console` (o texto do comando e da mensagem); `docs/ARQUITETURA.md` ("O modelo 6:
  a conta inteira") e os runbooks de onboarding e de homologação.
- **Testes:** o que rodou e o resultado, e o que fica para o CI, no PR.
- **Fica para depois:** o leitor de passagem do WAF e o medidor "analisado" (`feat/waf-de-passagem`, que acrescenta
  `waf` às categorias lidas de passagem e traz a passagem dos grupos do WAF que o Wazuh já lia); um leitor de passagem
  para os outros pesados (aplicação, ECS, API Gateway, flow logs no CloudWatch), que também precisa aplicar as regras
  dos logs das aplicações (100500 a 100504), hoje só no Wazuh; um leitor de passagem para o WAF e os flow logs de
  bucket, que hoje ficam fora da leitura por padrão.
