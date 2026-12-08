# Retomada da leitura do Wazuh sem reler a coleta, e o IP anterior do nó na 100202 ⚠️ altera o banco (migration) e `infra/` (04/12/2026)

- **Por quê:** numa troca de máquina do nó com o banco restaurado e o volume do manager novo, o módulo da AWS do Wazuh
  ficou sem o marcador das fontes e o `only_logs_after` da lista (o início da coleta) mandou reler todos os dias dela:
  alertas repetidos, o volume contado de novo no medidor e a regra 100202 (sessão do papel de leitura fora do IP do nó)
  em massa, porque os eventos relidos eram as leituras do nó antigo, com o IP antigo.
- **Retomada** (`AwsSource.resumeFrom`; `apps/api/src/aws/wazuh-source-health.ts` e `wazuh-sources.ts`): a fonte que já
  leu algo guarda o dia do último evento lido (com 30 min de folga na virada do dia, nunca depois de agora), e a lista
  sai do mais recente entre ele e o início da coleta, em todo tipo lido pelo Wazuh (trilha, flow logs, export do
  GuardDuty, WAF, grupos do CloudWatch Logs e cadastro anterior). A lista é a geração, e cada mudança reinicia o
  manager; por isso o ponto só é gravado com motivo, só anda para a frente e nunca muda porque o dia virou ou a leitura
  andou: (1) antes de a tarefa `wazuh-config` calcular a geração, quando o manager vai subir ou reiniciar de qualquer
  jeito (sem o sinal `applied`, na partida do nó; ou a lista do banco diferente da que o host tentou, o banco restaurado
  com o manager no ar), sem auditoria; (2) com o nó no ar, quando o sinal `progress` mostra o módulo sem o marcador da
  fonte ou com o marcador mais avançado dela antes do dia do ponto, uma vez só, com auditoria (`resumeFrom` e
  `resumeReason`). Conferido no código do módulo 4.14.9: ele começa cada fonte do maior entre o marcador e o
  `only_logs_after` e só grava os marcadores no fim da passagem pelo bucket; o que se relê é no máximo o dia do último
  evento.
- **IP anterior do nó** (`NODE_PREVIOUS_EGRESS_IPS=<ip>/32@<último dia>` no `node.conf`, opcional, até 4): o
  `wazuh-apply.sh` confere o formato e o calendário (um dia que não existe fica de fora com o aviso, sem derrubar o
  gerador) e passa ao gerador, que só põe o IP nas regras do papel de leitura (100200 a 100203) com o último dia de hoje
  (UTC) a 7 dias à frente, conferido a cada geração; sem a data, vencido ou com prazo maior, não vale. No dia seguinte
  ao último, a regra volta sozinha (um reinício do manager pelo timer de 15 min). Nenhuma regra nova: a 100202 segue no
  cenário SC-0014.
- **Runbook** (`docs/runbooks/migracao-no-wazuh.md`): a troca de máquina e a restauração com o Wazuh, na ordem que não
  deixa o host aplicar a lista do banco restaurado antes de o worker gravar o ponto. No nó antigo, o Wazuh e o worker
  param antes do último backup, com o Postgres no ar (o `backup.sh` direto, e não o `verax-backup`, que puxa o nó e o
  Wazuh). Na máquina nova, o Wazuh, o timer e o `.path` do `verax-wazuh-apply` (que aplicam a lista mesmo com o manager
  parado), o atualizador e o backup diário param antes de restaurar; o sinal `applied` é apagado depois; a API e o
  worker voltam pelo `start.sh up` (as migrations do dump de versão anterior); a conferência no banco diz o que é
  esperado e o que fazer quando falha; e só então o Wazuh e os gatilhos voltam. O `no-verax.md` aponta para ele.
- **Arquivos:** `apps/api/prisma/schema.prisma` e a migration `20261209120000_aws_source_resume_from`;
  `apps/api/src/aws/wazuh-sources.ts`, `wazuh-progress.ts` (o horário mais avançado de todas as regiões da fonte),
  `wazuh-source-health.ts`, `wazuh-config.ts` e os testes; `apps/api/test/wazuh-source-health.test.ts`,
  `wazuh-contract.test.ts` (a variável nova entre o host e o gerador) e `aws-onboarding-migration.test.ts` (a migration
  nova na lista das que só acrescentam); `infra/node/bin/wazuh-apply.sh`,
  `infra/node/node.conf.example`, `infra/node/tests/wazuh-apply-test.sh`, `infra/wazuh/scripts/render-manager-config.py`,
  `infra/wazuh/scripts/test-rules.sh`, `infra/wazuh/tests/test_render_manager_config.py`,
  `infra/wazuh/config/manager/rules/verax_reader_rules.xml.tmpl` (só o comentário); `docs/ARQUITETURA.md`,
  `docs/runbooks/no-verax.md` e o runbook novo `docs/runbooks/migracao-no-wazuh.md`.
- **Migration:** só acrescenta uma coluna `DATE` que aceita nulo; as fontes de hoje ficam sem ponto (a lista não muda
  na atualização). **Revisar linha a linha antes do merge.** **Dependências novas:** nenhuma.
- **Testes:** unitários da retomada (o dia, a folga, o relógio adiantado, só para a frente, cada motivo, o marcador de
  todas as regiões, dez dias de leitura sem mudar o ponto nem a geração, cada tipo de fonte na lista) e de integração
  com o banco (a máquina nova sai do dia do último evento já na primeira geração; cinco dias de leitura sem mudar a
  geração; o volume perdido com o nó no ar muda a lista uma vez só; o banco restaurado com o manager no ar); o gerador
  (o prazo de hoje a 7 dias, a volta da regra no dia seguinte, só com o IP de agora, formato); o `wazuh-apply-test.sh`;
  o `test-rules.sh` (o IP anterior no prazo, nível 0 na 100200 e na 100201).
- **Limites:** o dia do último evento é relido inteiro; o ponto antes da partida depende de o worker rodar antes de o
  host ler a lista (na partida normal, o indexer sobe antes; na restauração, o runbook para os gatilhos do host e apaga
  o `applied`; senão, vale a retomada por marcador perdido, com alguns minutos de releitura); nos grupos do CloudWatch
  Logs, um evento atrasado de um stream parado desde antes do dia do ponto fica de fora, também com o volume no lugar
  (o ponto anda a cada partida do nó; é o preço de não reler o grupo inteiro numa máquina nova); o IP anterior vale
  para qualquer evento no prazo.
- **Fora daqui (outros PRs):** o reinício do manager e as sessões da AWS.
