# Sem cópia de log bruto: o nó guarda só alerta, incidente, risco e evidência mínima ⚠️ altera o banco (migration), IAM e `infra/` (07/12/2026)

- **Por quê:** regra do responsável (04/12/2026): a Verax nunca guarda nem faz backup do log bruto do cliente. O tar do
  volume de logs do manager de um nó antigo tinha `archives/2026` e `firewall/2026` com arquivos, e um roteiro de migração
  copiou os volumes do Wazuh (indexer, snapshots e logs) para fora do nó. Desenho em `docs/ARQUITETURA.md` ("Sem cópia de
  log bruto").
- **De onde vinham `archives/` e `firewall/`:** padrão da imagem. O analysisd abre os dois todo dia mesmo com o `logall`
  desligado (o do archives fica vazio), e o `analysisd.log_fw=1` do `internal_options.conf` grava no `firewall.log` todo
  evento decodificado como firewall, com ou sem alerta. Conferido num manager 4.14.9 avulso: um evento do iptables sem
  regra de nível 5 entrou no `firewall.log` e em nenhum alerta; com `analysisd.log_fw=0`, o mesmo evento não deixou rastro
  em `logs`, `queue` nem `stats`, e a falha de login no sshd (nível 5) chegou ao `alerts.json`.
- **O que mudou:**
  - **Evento do alerta no achado:** coluna `Finding.alertEvent` (JSONB, CHECK de objeto e 8 KiB). Os três syncs que leem o
    indexer gravam na chegada o evento reduzido (`apps/api/src/alerts/alert-event.ts`): horário, regra, agente, decoder,
    origem e os campos decodificados dos mais rasos para os mais fundos, com texto de até 256 caracteres, listas de até 10,
    até 80 campos e 6 KiB, nome de segredo sem valor, JWT solto mascarado e URLs mascaradas como o `raw-url-mask.ts`; nunca
    o `full_log` nem o `previous_output`. O que ficou de fora é contado em `_excerpt.omitted`. O achado de IOC (990602)
    leva o mesmo evento. O detalhe mostra o `alertEvent` sem consultar o indexer; só o achado gravado antes relê o indexer.
  - **Retenção mínima:** índice do Wazuh com 7 dias (padrão e teto do `configure-indexer.sh` e do Terraform do EC2), sem
    snapshot (a versão nova apaga a política `verax-diario`, os snapshots e o repositório de um nó de antes), sem cópia
    para o S3. No manager, `logs/alerts/**/*.gz` e `*.sum` com mais de 3 dias saem, e em `archives` e `firewall` sai tudo
    o que não é o arquivo do dia (o do dia com conteúdo é esvaziado, com aviso).
  - **Guarda:** o `render-manager-config.py` para sem escrever nada se o `ossec.conf` final ligar `logall`,
    `logall_json`, `alerts_log` ou `email_notification`, baixar o `log_alert_level` de 5 ou ganhar um bloco de primeiro
    nível fora da lista (`<integration>`, `<syslog_output>`, `<database_output>`...), e escreve o
    `local_internal_options.conf` com `analysisd.log_fw=0`. O `infra/wazuh/tests/test_raw_log_guard.py` (job do Wazuh no
    `iac.yml`, todo PR) confere isso, o filebeat só em `wazuh-alerts-*`, os tetos de 7 e 3 dias, a ausência de snapshot e
    que nenhum script de `infra/` cita o caminho no host dos volumes do Wazuh. Regra 11 no `CLAUDE.md`.
  - **Runbooks:** "Migração e restauração de um nó: só o banco e os segredos" em `docs/runbooks/no-verax.md`, com a
    conferência; `no-na-aws.md` e `instalacao-no-cliente.md` apontam para ela; sai o roteiro de restaurar snapshot do
    indexer (`infra/wazuh/README.md` e `scripts/restore-snapshot.sh`).
  - **Painel:** a seção do detalhe vira "Evento do alerta", diz que o log bruto fica na conta de origem e quantos campos
    ficaram de fora; "Plano e uso" diz que o log bruto nunca é guardado.
- **Depois da revisão (07/12/2026):**
  - os testes de migration (`aws-onboarding-migration`, `alert-cases-migration`) conhecem a migration nova (o CI estava
    vermelho por eles);
  - o evento do alerta de integridade de arquivo (FIM) leva os campos escolhidos do `syscheck` (caminho, o que mudou, o
    antes e o depois, hashes e quem mudou), nunca o `diff`;
  - a máscara pelo nome do campo usa a lista da máscara das URLs (`senha`, `secret_key`, `sessionid`, `credential`,
    `chave`, `signature`, e-mail, telefone, CPF), menos o que só identifica o segredo (`accessKeyId`, `keyName`,
    `errorCode`, SID do Windows); o par `{ name, value }` é visto pelo nome que carrega; verdadeiro e falso ficam; CPF,
    CNPJ, cartão e celular saem de todo texto. O painel diz só o que a máscara faz (quem agiu continua visível);
  - a lista fica na ordem de origem;
  - tarefa nova do worker, `alert-event-backfill`: grava o evento enxuto nos achados de antes da coluna (Wazuh, últimos
    31 dias, em lotes de 100 pelo indexer, sem mexer no `updatedAt`); o detalhe de um achado antigo relido no indexer sai
    no mesmo formato enxuto;
  - o `configure-indexer.sh` não troca mais a política dos índices que já existem: os de antes seguem os 30 dias com que
    nasceram até sair (o prazo do preenchimento), e os novos nascem com 7. Os snapshots saem antes da política `verax-diario`,
    e de novo depois dela;
  - a guarda recusa módulo fora da lista (`<wodle name="command">`); o comentário do `ossec.conf` fala dos prazos novos;
  - o roteiro de migração leva também o marcador de leitura do módulo da AWS (`s3_cloudtrail.db` e `aws_services.db`,
    só metadados), com a conferência das colunas; sem ele, o manager novo relia tudo desde o onboarding e os achados
    repetiam. O "nada duplica" saiu da ARQUITETURA e do runbook.
- **Infra e IAM:** `infra/terraform/modules/wazuh` (sem o bucket `wazuh-backup` e as permissões dele; retenção padrão 7 e
  teto 7), `infra/wazuh/scripts/bootstrap-host.sh` (tira o timer `verax-snapshot-sync`),
  `infra/cloudformation/verax-control-node.yaml` (o papel do nó perde `indexer-snapshots/*` no bucket do nó),
  `infra/node/bin/wazuh-alerts-cleanup.sh`, `infra/wazuh/scripts/configure-indexer.sh` e `ci-test.sh`.
- **Migration:** `20261209120000_finding_alert_event`, só acrescenta (coluna que aceita nulo e CHECK `NOT VALID`);
  **revisar linha a linha antes do merge**. **Dependências novas:** nenhuma.
- **Testes:** `infra/wazuh/tests` (93, 2 pulados por permissão POSIX no Windows), shellcheck dos scripts, a suíte
  inteira da API com o banco, `alert-event` e `alert-event-backfill` inclusive, e os do painel (`finding-evidence`,
  `plan-page`). O `ci-test.sh` de ponta a ponta e os e2e do painel ficam para o CI.
- **Fica para o responsável:** apagar as cópias do Wazuh feitas fora do repositório numa migração (o `wazuh.tgz` do
  resgate) e o disco da VM antiga; o snapshot diário do disco da VM (7 dias) inclui os volumes do Wazuh; o `path.repo` e o
  volume `indexer-snapshots` vazios saem num PR seguinte.
