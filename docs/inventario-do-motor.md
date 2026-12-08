# Inventário do motor de detecção (Wazuh)

O que hoje depende do Wazuh no produto, para os PRs da fase 2 da independência do motor (desenho em
[`docs/ARQUITETURA.md`](ARQUITETURA.md), "Independência do motor de detecção"). Cada PR da fase 2 risca aqui o que
resolver.

- **Base:** a `main` em `e3bfbf47` (04/12/2026); as regras do consenso de CloudTrail (100325 a 100350, 07/12/2026)
  atualizaram as linhas das seções 1 e 4 que citam `verax_aws_critical_rules.xml`. Trabalhos em andamento no mesmo dia (o catálogo publicado na imagem, a
  leitura da conta inteira, o log do WAF lido de passagem e o evento enxuto guardado com o achado) mexem em pontos daqui;
  quem entrar depois atualiza a linha. Os acréscimos de 07/12/2026 (a seção 4.5, a saúde da ingestão nas seções 3 e 5,
  as credenciais do módulo e os leitores da API que usam `alerts/wazuh-alert.ts`) foram conferidos na `main` em
  `f9cc8810`.
- **Como foi feito:** leitura dos arquivos e busca no código (`git grep`). Os níveis das regras de fábrica foram lidos do
  `0350-amazon_rules.xml` da imagem `wazuh/wazuh-manager:4.14.9` fixada em `infra/wazuh/docker-compose.yml`. Cada
  referência `arquivo:linha` deste arquivo foi conferida por script no dia (o PR diz qual).
- **Caminhos:** `rules/` é `infra/wazuh/config/manager/rules/`, `scripts/` é `infra/wazuh/scripts/` e `src/` é
  `apps/api/src/`, salvo quando o caminho vem inteiro.

## 1. Regras XML da Verax

São 70 elementos `<rule>` em seis arquivos de `rules/`: `verax_app_rules.xml` (5), `verax_aws_critical_rules.xml` (51),
`verax_aws_flow_rules.xml` (2), `verax_aws_rules.xml` (3, sobrescrevendo regras de fábrica), `verax_aws_waf_rules.xml`
(3) e o modelo `verax_reader_rules.xml.tmpl` (6). Só a 100342 usa `different_*` (`different_field`); nenhuma usa
`if_level`, `if_group`, `if_fts` ou `global_frequency`.

### 1.1 Contagem e sequência

Vão para o correlacionador do produto. "Base abaixo do corte" quer dizer que a regra de base tem nível menor que o
`log_alert_level` do nó (5), nunca chega ao indexer, e por isso a contagem só sai do motor junto com o coletor próprio da
fonte.

**Um evento, um alerta.** No Wazuh, o evento que completa a contagem sai com o ID da correlação, e não com o da base: o
6º login com falha chega como 80255, e o 5º bloqueio de injeção chega como 100512 (`scripts/test-rules.sh:201-204` e
`:1124-1125`). Quem tira uma correlação do motor tem de reemitir esse evento como a regra de base, senão ele some da
contagem e do achado de base.

| Regra  | Onde                                     | Construção                                                                                                                                | O que faz                                                                                                                                                             | Para onde vai no produto                                                                                                                                                                                            |
| ------ | ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 80252  | `rules/verax_aws_rules.xml:15`           | `overwrite` da de fábrica; `frequency="22"`, `timeframe="600"`, `if_matched_sid` 80251, `same_field` `aws.aws_account_id`                 | 22 `DeleteObjects` (80251, nível 3) em 10 min na mesma conta. **Inalcançável na 4.14.9** (seção 1.3)                                                                  | Coletor do CloudTrail, como regra nova: lá ela veria todo `DeleteObjects`, então o limiar é revisto e ela passa pela sombra antes de alertar                                                                        |
| 80255  | `rules/verax_aws_rules.xml:26`           | `overwrite`; `frequency="6"`, `timeframe="360"`, `if_matched_sid` 80254, `same_field` conta                                               | 6 logins com falha no console (80254, nível 5) em 6 min na mesma conta                                                                                                | Produto, contando os achados 80254 no Postgres (um por `eventID`); o 6º evento, que o motor entrega como 80255, entra reemitido como 80254                                                                          |
| 80443  | `rules/verax_aws_rules.xml:37`           | `overwrite`; `frequency="8"`, `timeframe="120"`, `ignore="60"`, `if_matched_sid` 80442, `same_field` Web ACL e IP                         | 8 bloqueios do WAF (80442, nível 3) do mesmo IP na mesma Web ACL em 2 min                                                                                             | Coletor do WAF (base abaixo do corte)                                                                                                                                                                               |
| 100400 | `rules/verax_aws_flow_rules.xml:58`      | `frequency="40"`, `timeframe="120"`, `ignore="60"`, `if_matched_sid` 80402, `same_field` conta e origem                                   | Varredura: 40 registros rejeitados (80402, nível 4) do mesmo endereço em 2 min                                                                                        | Coletor dos flow logs (base abaixo do corte)                                                                                                                                                                        |
| 100401 | `rules/verax_aws_flow_rules.xml:43`      | `frequency="15"`, `timeframe="120"`, `ignore="60"`, `if_matched_sid` 80402, porta 22 ou 3389, `same_field` conta, origem, destino e porta | Insistência em porta de administração remota                                                                                                                          | Coletor dos flow logs; vence a 100400 nos mesmos registros (`supersedes`)                                                                                                                                           |
| 100503 | `rules/verax_app_rules.xml:69`           | `frequency="5"`, `timeframe="600"`, `ignore="600"`, `if_matched_sid` 100502, sem `same_field`                                             | 5 rejeições não tratadas (100502, nível 3) em 10 min, somando todos os grupos do nó (o evento não diz o grupo)                                                        | Coletor do CloudWatch Logs, por conta e grupo (o coletor sabe os dois)                                                                                                                                              |
| 100512 | `rules/verax_aws_waf_rules.xml:53`       | `frequency="5"`, `timeframe="600"`, `if_matched_group` `verax_waf_injection`, `same_field` Web ACL e IP                                   | 5 bloqueios de injeção (100510 ou 100511, nível 8) do mesmo IP na mesma Web ACL em 10 min                                                                             | Coletor do WAF, com a 80443. A base chega ao indexer, mas não ao Postgres um a um: o achado da 100510 e da 100511 junta Web ACL, IP e hora cheia (`src/alerts/wazuh-alert.ts:520-527`), e a tabela não tem contador |
| 100342 | `rules/verax_aws_critical_rules.xml:685` | `frequency="10"`, `timeframe="300"`, `if_matched_sid` 100341, `same_field` conta e identidade, `different_field` `secretId`               | 10 leituras de segredo (100341, nível 3) por pessoa ou chave de longa duração em 5 min; no Wazuh, 9 anteriores com segredo diferente do da última (2 segredos bastam) | Coletor do CloudTrail (base abaixo do corte), como `value_count` de segredos distintos                                                                                                                              |
| 100344 | `rules/verax_aws_critical_rules.xml:709` | `frequency="20"`, `timeframe="300"`, `if_matched_sid` 100343, `same_field` conta e identidade                                             | 20 leituras de parâmetro cifrado (100343, nível 3) por pessoa ou chave de longa duração em 5 min                                                                      | Coletor do CloudTrail (base abaixo do corte)                                                                                                                                                                        |
| 100350 | `rules/verax_aws_critical_rules.xml:800` | `frequency="200"`, `timeframe="600"`, `if_matched_sid` 100349, `same_field` conta e identidade                                            | 200 invocações do Bedrock (100349, nível 3) com credencial de usuário fora do console em 10 min                                                                       | Coletor do CloudTrail (base abaixo do corte), junto com o "IP novo" por chave, que pede memória                                                                                                                     |

`ignore` sem contagem (a regra inteira calada por um tempo depois de um alerta): 100500 e 100501
(`rules/verax_app_rules.xml:42` e `:52`, 60 s) e 100504 (`:75`, 600 s). No produto, vira `suppress` por chave do grupo.

### 1.2 `if_sid` sem estado

- **Cadeia do CloudTrail** (`if_sid` 80200, 80202, 80203, 80250, 80251, 80253 e 80254: "qualquer evento do CloudTrail,
  em qualquer profundidade da cadeia de fábrica"), 47 regras:
  - `rules/verax_reader_rules.xml.tmpl:29`, `:39`, `:49`, `:61`, `:76` e `:86` (100200 a 100205);
  - `rules/verax_aws_critical_rules.xml:59`, `:85`, `:102`, `:130`, `:144`, `:158`, `:176`, `:190`, `:206`, `:221`,
    `:234`, `:249`, `:265`, `:293`, `:339`, `:356`, `:369`, `:385`, `:398` e `:814` (100300, 100302, 100303, 100305 a
    100315 e 100319 a 100324);
  - `rules/verax_aws_critical_rules.xml:421`, `:447`, `:460`, `:475`, `:494`, `:507`, `:520`, `:538`, `:553`, `:578`,
    `:593`, `:609`, `:623`, `:639`, `:675`, `:698`, `:736`, `:750`, `:763`, `:776` e `:790` (as do consenso: 100325,
    100327 a 100334, 100336 a 100341, 100343 e 100345 a 100349).

  Destino: some, e a regra fica autocontida ("evento do CloudTrail"). É também uma dependência escondida da versão: o
  `scripts/test-rules.sh` falha se uma versão nova do Wazuh trouxer outra regra nessa cadeia.

- **Refinamento do mesmo evento** (a filha mais específica), 9 regras. Destino: regra autocontida, mais `supersedes`.

  | Regra                   | Onde                                                      | Filha de | O que refina                                                          |
  | ----------------------- | --------------------------------------------------------- | -------- | --------------------------------------------------------------------- |
  | 100301                  | `rules/verax_aws_critical_rules.xml:74`                   | 100300   | Login com a root sem MFA                                              |
  | 100304                  | `rules/verax_aws_critical_rules.xml:117`                  | 100303   | Chave criada pela root para um usuário IAM                            |
  | 100316, 100317 e 100318 | `rules/verax_aws_critical_rules.xml:307`, `:317` e `:327` | 100315   | Grupo aberto em todas as portas, em porta de administração e de banco |
  | 100326                  | `rules/verax_aws_critical_rules.xml:434`                  | 100325   | Seletores que deixam de gravar eventos de gerenciamento ou de escrita |
  | 100335                  | `rules/verax_aws_critical_rules.xml:566`                  | 100334   | MFA desativado pela root                                              |
  | 100510 e 100511         | `rules/verax_aws_waf_rules.xml:32` e `:43`                | 80442    | Bloqueio do WAF por regra de injeção (de grupo da AWS ou do cliente)  |

- **Silêncio** (`level="0"` dentro da cadeia): 100200 e 100201 (`rules/verax_reader_rules.xml.tmpl:28` e `:38`), as
  leituras e a entrada no papel de leitura vindas do IP do próprio nó. Destino: `kind: suppression` no catálogo,
  aplicada pelo coletor antes de avaliar.
- **Precedência implícita entre irmãs:** o Wazuh tenta primeiro as de nível 0, depois as de nível mais alto e, no empate,
  a ordem dos arquivos (`rules/verax_aws_critical_rules.xml:21` e `rules/verax_aws_flow_rules.xml:42`). Destino:
  `supersedes`.

### 1.3 Outras construções presas ao motor

- **`<location>^Wazuh-AWS$</location>`** em 100500, 100501, 100502 e 100504 (`rules/verax_app_rules.xml:43`, `:53`,
  `:63` e `:76`): a linha do CloudWatch Logs só é reconhecida pelo cabeçalho do módulo da AWS. Destino: o coletor marca a
  fonte que leu.
- **Campo ausente testado no texto do evento** (`<match type="pcre2" negate="yes">"errorCode"\s*:`), em 39 regras de
  `verax_aws_critical_rules.xml` (com `invokedBy` também na 100303, na 100324, nas bases 100341, 100343 e 100349 e na
  100345, `:107`, `:819`, `:679`, `:703`, `:795` e `:741`; nas do Bedrock, também a sessão do console, `sessionCredentialFromConsole`):
  o Wazuh não sabe testar a falta de um campo. Destino: o avaliador próprio lê o JSON.
- **PCRE2 sobre o JSON como texto** (`(?(DEFINE)...)`) para política, ACL, grupo de segurança e snapshot (100306 a
  100309, 100314 a 100319), com o limite de 2.047 caracteres por elemento que o `test-rules.sh` confere. Destino: leitura
  estruturada no avaliador próprio.
- **`overwrite="yes"`** de três regras de fábrica (`rules/verax_aws_rules.xml:15`, `:26` e `:37`): depende do texto da
  regra de fábrica de cada versão.
- **Lista CDB:** a 80202 só aceita os eventos da lista `aws-eventnames` (`infra/wazuh/config/manager/ossec.conf:103`), e
  dela descendem a 80203, a 80250 e a 80251. Na 4.14.9, o `DeleteObjects` não está na lista: a 80251 e a 80252 nunca
  disparam (o `scripts/test-rules.sh:209-216` confere isso). E a 80250 não é "qualquer chamada com erro": é o
  `errorCode` `AccessDenied` num evento da lista. A lista é dependência de paridade do coletor do CloudTrail: um
  avaliador próprio que reproduza a 80250 sem ela gera muito mais achados baixos que hoje.
- **MITRE:** o XML traz só a técnica; a tática vem do banco MITRE do Wazuh na hora do alerta, que não conhece técnicas
  novas (a T1666 ficou como T1484, `rules/verax_aws_critical_rules.xml:352`; nas regras do consenso, a T1555 e a T1496
  no lugar da T1555.006 e da T1496.004).

## 2. Código que lê `wazuh-alerts-*` ou campos do motor

### 2.1 API e worker

| Onde                                               | O que lê                                                                                                                                                              |
| -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/indexer/alert-queries.ts:10`                  | `ALERTS_INDEX = 'wazuh-alerts-*'`, o único índice que a API lê                                                                                                        |
| `src/indexer/alert-queries.ts:12-23`               | Os campos de filtro do motor: `id`, `rule.id`, `rule.level`, `rule.groups`, `data.integration`, `data.aws.aws_account_id`, `data.aws.source`, `agent.id` e `location` |
| `src/indexer/alert-queries.ts:76-80`               | `range` em `rule.level`                                                                                                                                               |
| `src/indexer/alert-queries.ts:118`                 | Ordem por `timestamp` e pelo `id` do alerta (o cursor)                                                                                                                |
| `src/indexer/alert-queries.ts:131-139`             | Um alerta pelo `id` do Wazuh                                                                                                                                          |
| `src/indexer/indexer.client.ts:74`                 | Recusa qualquer outro índice                                                                                                                                          |
| `src/main.ts:33` e `src/worker.ts:363`             | Criam o `IndexerClient`                                                                                                                                               |
| `src/alerts/sync-query.ts:92-97`                   | Página da AWS: `data.integration = aws`, `data.aws.source`, `rule.level >= 5` e `agent.id = 000`                                                                      |
| `src/alerts/sync-query.ts:115-118`                 | Página dos agentes: `agent.id != 000` e `rule.level >= 7`                                                                                                             |
| `src/alerts/sync-query.ts:137-142`                 | Página do CloudWatch Logs: `agent.id = 000`, `location = Wazuh-AWS`, `data.integration != aws` e `rule.level >= 7`                                                    |
| `src/alerts/sync-query.ts:150-161`                 | O cursor pelos valores de ordenação do indexer                                                                                                                        |
| `src/alerts/wazuh-alert.ts:137-155`                | O envelope: `id`, `timestamp`, `rule.{id,level,description,groups,mitre}`, `data.integration` e `data.aws`                                                            |
| `src/alerts/wazuh-alert.ts:267-295`                | As contas em `data.aws` por fonte (`aws_account_id`, `recipientAccountId`, `accountId` e ARNs)                                                                        |
| `src/alerts/wazuh-alert.ts:297-388`                | Os detalhes de cada fonte em `data.aws.*` (CloudTrail, GuardDuty, WAF e flow logs, com `log_info.log_file`)                                                           |
| `src/alerts/wazuh-alert.ts:450-490`                | A identidade nativa do evento em `data.aws.*`                                                                                                                         |
| `src/alerts/wazuh-alert.ts:612`                    | O bucket que o módulo leu (`data.aws.log_info.s3bucket`), que decide o dono                                                                                           |
| `src/alerts/agent-alert.ts:37-40`                  | `agent.id` decide o sync                                                                                                                                              |
| `src/alerts/agent-alert.ts:72-89`                  | O envelope com `agent.id` e `agent.name`                                                                                                                              |
| `src/alerts/agent-alert.ts:95-106`                 | As contas citadas em `data.aws` no log do agente                                                                                                                      |
| `src/alerts/agent-alert.ts:139-145`                | `decoder.name`, `data.srcip`, `data.srcuser`, `data.dstuser` e `data.win.eventdata.targetUserName`                                                                    |
| `src/alerts/cloudwatch-alert.ts:84-88`             | `agent.id`, `location` e `data.integration`                                                                                                                           |
| `src/alerts/cloudwatch-alert.ts:100-103`           | `full_log` (o evento de bucket cortado)                                                                                                                               |
| `src/alerts/cloudwatch-alert.ts:131-133`           | `decoder.name`, `data.srcip`, `data.srcuser` e `data.dstuser`                                                                                                         |
| `src/alerts/alert-sync.ts:217-221`                 | `isAgentAlert` e `parseWazuhAlert` sobre o documento                                                                                                                  |
| `src/alerts/agent-alert-sync.ts:192`               | `parseAgentAlert`                                                                                                                                                     |
| `src/alerts/cloudwatch-alert-sync.ts:263` e `:325` | `parseCloudWatchAlert`                                                                                                                                                |
| `src/alerts/raw-alert.ts:17`                       | Tira `full_log` e `previous_output` do alerta mostrado no detalhe                                                                                                     |
| `src/alerts/alert-event.ts`                        | O evento do alerta enxuto e mascarado gravado no achado (`Finding.alertEvent`): `timestamp`, `rule`, `agent`, `decoder`, `location` e `data`                          |
| `src/findings/indexer-raw-events.ts:14-15`         | O alerta antigo, pelo `rawEventId`, no indexer                                                                                                                        |
| `src/alerts/alert-owner.ts:8-28`                   | O dono pelo bucket que o módulo leu                                                                                                                                   |
| `src/alerts/cloudwatch-ownership.ts`               | A prova do dono pela configuração aplicada no manager                                                                                                                 |

Destino de tudo isso: o adaptador `detection/engines/wazuh4/`. O dono pelo bucket e a prova do CloudWatch Logs perdem a
razão de ser com o coletor próprio, que sabe a conta e a fonte de cada evento.

**Fora do caminho dos alertas, quem usa `src/alerts/wazuh-alert.ts`** (não leem documento do motor, mas importam do
arquivo que vai para o adaptador):

| Onde                                                                                                             | O que usa                                                                                                                                                                                                                                                               |
| ---------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/aws/findings/guardduty.ts:4`, `:177-210` e `:225`                                                           | O GuardDuty lido pela API monta um alerta no formato do Wazuh (`WazuhAwsAlert`), com a regra 8030x e o nível dela (`guardDutyWazuhRule`, `src/aws/findings/finding-keys.ts:65` e `:76-79`, que imita a regex do Wazuh pelo `wazuhNumberText`), e chama `toFindingDraft` |
| `src/aws/findings/inspector.ts:3`, `src/aws/findings/security-hub.ts:4` e `src/aws/findings/finding-fields.ts:2` | Os utilitários genéricos `at`, `ip` e `normalizeTimestamp`                                                                                                                                                                                                              |

Destino: os utilitários genéricos e o `guardDutyAlertFields` (que lê o registro da AWS, e não campo do motor) vão para
um módulo neutro, e o GuardDuty pela API passa a emitir o evento interno direto, com a 8030x como ID Verax (passo 1 da
ordem de migração; "Onde fica o adaptador" na ARQUITETURA).

### 2.2 Contrato da API e painel

| Onde                                                                                   | O que lê                                                                                                                        |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `packages/shared/src/findings.ts:189`                                                  | `FindingDetail.rawEvent`: o alerta do Wazuh lido no indexer (sem `full_log` nem `previous_output`), inteiro, no contrato da API |
| `src/findings/findings.service.ts:480`                                                 | Preenche o `rawEvent` do detalhe com o `alertEvent`; só o achado antigo cai no `findings/indexer-raw-events.ts`                 |
| `apps/web/src/features/findings/finding-explanation.tsx:25-30` e `:39`                 | `rawAws`: o `data.aws` do alerta, de onde sai a alteração (`extractFindingChange`) quando a API não a tem gravada               |
| `apps/web/src/features/findings/finding-detail.tsx:155-171`                            | "Evento do alerta": o evento enxuto do Wazuh, em JSON, e quantos campos ficaram de fora (`_excerpt.omitted`)                    |
| `apps/web/src/mocks/findings-fixtures.ts:649` e `apps/web/src/mocks/finding-change.ts` | O modo de demonstração monta o evento bruto no formato do Wazuh                                                                 |

O `extractFindingChange` (`packages/shared/src/finding-change.ts:909`) lê o registro do CloudTrail no formato da AWS (o
que o módulo copia em `data.aws`), e não campo do motor: serve ao adaptador e ao coletor sem mudar.

Destino: o `rawEvent` passa a ser a evidência mínima do evento (`evidence`). Desde 07/12/2026 (sem cópia de log bruto) o
detalhe já mostra o `Finding.alertEvent`, o evento enxuto gravado na chegada, mas ainda no formato do Wazuh. O documento
do motor fica só para os achados antigos, lido pelo `engine.alertRef` enquanto o indexer o guarda (7 dias), e o painel
só o mostra como JSON, sem ler campo dele. A alteração sai só da API (o adaptador já a extrai,
`src/alerts/wazuh-alert.ts:319`), e o `rawAws` do painel sai quando todo nó tiver a rota da alteração (passo 1 da ordem
de migração).

### 2.3 Nó e scripts

| Onde                                                                           | O quê                                                                                                     |
| ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| `infra/wazuh/config/manager/ossec.conf:36`                                     | O corte dos alertas do nó (`log_alert_level` 5)                                                           |
| `infra/wazuh/config/manager/ossec.conf:98-110`                                 | `<ruleset>`, as listas CDB e `etc/rules` (a 5.0 não sobe com `<ruleset>`)                                 |
| `infra/wazuh/config/manager/ossec.conf:112-117`                                | `<rule_test>` (o `wazuh-logtest`)                                                                         |
| `infra/wazuh/config/indexer/roles-verax.yml:9` e `:40`                         | Os papéis de leitura (API) e de escrita (filebeat) em `wazuh-alerts-*`                                    |
| `infra/wazuh/config/indexer/ism-retention.json:19`                             | A retenção dos índices de alertas                                                                         |
| `scripts/configure-indexer.sh:69`, `:84` e `:123`                              | O modelo de 1 shard, o pipeline dos alertas (sem o `previous_output`) e a retenção nos índices de alertas |
| `scripts/init-security.sh:10-11`                                               | Os papéis `verax_api_read` e `wazuh_filebeat`                                                             |
| `scripts/render-manager-config.py:559`, `:583`, `:612` e `:637`                | `<bucket>`, `<service type="cloudwatchlogs">` e `<wodle name="aws-s3">`                                   |
| `scripts/render-manager-config.py:780-788`                                     | As regras locais copiadas para `etc/rules`                                                                |
| `scripts/export-aws-progress.py:43-45`                                         | Os marcadores do módulo em `/var/ossec/wodles/aws`                                                        |
| `infra/node/bin/wazuh-progress.sh:31` e `:39`                                  | O exportador dos marcadores, no host                                                                      |
| `infra/node/bin/wazuh-alerts-cleanup.sh` e `infra/node/bin/install.sh:300`     | A limpeza dos alertas antigos do manager                                                                  |
| `infra/node/compose.wazuh.yaml:109` e `:164`                                   | As regras montadas no gerador e o usuário do filebeat                                                     |
| `scripts/ci-test.sh:247`, `:252`, `:261`, `:292` e `:381`                      | Testes do nó com `wazuh-alerts-*`                                                                         |
| `scripts/smoke-test.sh:73-74` e `:87`                                          | Testes do nó com `wazuh-alerts-*`                                                                         |
| `scripts/test-rules.sh:152-153` e `:191-194`                                   | O `wazuh-logtest` pelo socket local, que testa todas as regras XML                                        |
| `infra/wazuh/README.md:140` e `docs/runbooks/homologacao-onboarding-aws.md:90` | Consulta manual aos alertas                                                                               |

### 2.4 Testes da API com documentos do motor

`apps/api/test/support/fake-indexer.ts:56`, `apps/api/test/indexer/` (consultas e cliente), `apps/api/test/alerts/`
(`wazuh-alert`, `agent-alert`, `vpc-cloudwatch-alert`, `app-waf-rules`, `aws-mitre`, `finding-draft` e `alert-owner`),
`apps/api/test/alert-sync.test.ts`, `apps/api/test/agents.test.ts`, `apps/api/test/finding-change.test.ts`,
`apps/api/test/aws/findings/finding-records.test.ts`, `apps/api/test/findings/indexer-raw-events.test.ts` e
`apps/api/test/wazuh-contract.test.ts`. Os documentos deles viram os testes dourados do adaptador (passo 1 da ordem de
migração).

## 3. API do servidor do Wazuh (porta 55000)

| Caminho                                                                         | Onde                                                                                                                                     | Uso                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Na 5.0                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /manager/daemons/stats?daemons_list=wazuh-analysisd`                       | `src/usage/wazuh-stats.ts:20`, chamada pela tarefa `wazuh-usage` a cada 5 min (`src/worker.ts:572-576`)                                  | **Produção:** o medidor de volume do nó (bytes recebidos pelo analysisd; na célula, `NODE_USAGE_ANALYSISD`, `src/usage/wazuh-usage.ts:25`). Conta também o volume dos agentes nas instâncias, que passa pelo mesmo analysisd (`src/usage/wazuh-usage.ts:89`). E é a **saúde da ingestão da AWS**: o contador de eventos do módulo (`modules_breakdown.aws`, `src/usage/wazuh-stats.ts:89`) grava o `IngestHealth.lastProgressAt` (`src/usage/wazuh-usage.ts:169-172` e `:409-441`), de onde saem o aviso `aws_ingestion_stalled` e a Torre (abaixo) | Sai (`/manager/*`). É o único uso de produção da lista proibida, anterior à regra. O volume e a saúde da AWS passam ao coletor próprio, fonte por fonte, na mesma virada; o volume dos agentes continua aqui enquanto houver agente, e na 5.0 sai das estatísticas que ela grava no indexer (o índice `wazuh-agent-stats` e os `wazuh-metrics-*`, a conferir na versão final) |
| O mesmo                                                                         | `scripts/init-api-users.sh:3` e `:215` (o papel `verax_stats`, só `manager:read`), `scripts/smoke-test.sh:134`, `scripts/ci-test.sh:311` | Criação do usuário e conferências                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Sai junto                                                                                                                                                                                                                                                                                                                                                                     |
| `GET /rules?limit=1`                                                            | `scripts/smoke-test.sh:136`                                                                                                              | Só teste negativo (espera 403)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Sai; o teste muda                                                                                                                                                                                                                                                                                                                                                             |
| `/decoders`, `/lists`, `/logtest`, `/active-response`, `/syscollector` e `/sca` | Nenhum                                                                                                                                   | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | —                                                                                                                                                                                                                                                                                                                                                                             |
| `wazuh-logtest` (a ferramenta local, não a API)                                 | `scripts/test-rules.sh:152-153` e `:191-194`                                                                                             | CI das regras XML                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Some (o manager não avalia regra); vira os eventos de teste do catálogo no avaliador                                                                                                                                                                                                                                                                                          |
| Resposta ativa                                                                  | Desligada no manager e nos agentes (`scripts/smoke-test.sh:169` confere)                                                                 | Os bloqueios usam o IP set do WAF da AWS (`src/waf-blocks/`), não o Wazuh                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Conforme                                                                                                                                                                                                                                                                                                                                                                      |
| `POST /security/user/authenticate` e `/security/*`                              | `scripts/init-api-users.sh:120` e `:164-202`, `src/usage/wazuh-stats.ts:21`, `infra/node/bin/wazuh-agents-export.sh:52`                  | Login e manutenção dos usuários da API                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Continuam                                                                                                                                                                                                                                                                                                                                                                     |
| `GET /agents?select=...`                                                        | `infra/node/bin/wazuh-agents-export.sh:28` e `:64`                                                                                       | A lista dos agentes para o worker                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Continua; o usuário `wazuh-wui` (`:51`) vira `wazuh-internal-client`                                                                                                                                                                                                                                                                                                          |
| `GET /cluster/status`                                                           | `scripts/init-api-users.sh:218` e `scripts/smoke-test.sh:135`                                                                            | Só teste negativo                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Fora da lista                                                                                                                                                                                                                                                                                                                                                                 |

**Quem depende do `IngestHealth.lastProgressAt` da AWS** (gravado só pela tarefa `wazuh-usage`, no nó dedicado; na
célula, a observação fica limpa):

| Onde                                          | O quê                                                                                                              |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `src/notifications/ingestion-notices.ts:3-20` | O aviso `aws_ingestion_stalled` ao cliente, uma vez por parada (enfileirado em `src/usage/wazuh-usage.ts:409-441`) |
| `src/tower/tower-rules.ts:53-58` e `:92-101`  | "Sem logs novos da AWS": o prazo de parada (2 h) e `awsLogsStalledSince`, a regra única da Torre e do aviso        |
| `src/tower/tower-rules.ts:178-182`            | O sinal de vida de cada conta AWS conectada (a conta calma não fica silenciosa)                                    |
| `src/tower/tower-rules.ts:298`                | O último dado da fonte AWS na saúde da coleta                                                                      |
| `src/tower/tower.service.ts:160-175`          | A leitura do `IngestHealth` para a Torre                                                                           |

Destino: o coletor grava o andamento de cada fonte no mesmo `IngestHealth` na virada dela, junto com a cobrança, já
medido em sombra; o PR da virada traz o teste de que ela não dispara `aws_ingestion_stalled` ("Coleta própria da AWS"
na ARQUITETURA).

## 4. Dependências de `rule.id` e `rule.level` do motor

### 4.1 Corte e severidade pelo nível

- Corte do nó: `infra/wazuh/config/manager/ossec.conf:36` (5).
- Corte do sync: `src/alerts/sync-query.ts:29` (AWS, 5) e `:47` (agentes e CloudWatch Logs, 7), aplicados em `:95`,
  `:117` e `:141`; conferido de novo no leitor em `src/alerts/agent-alert-sync.ts:201` e
  `src/alerts/cloudwatch-alert-sync.ts:276`.
- Severidade pelo nível: `src/alerts/finding-draft.ts:113-123` (`findingSeverity`) e `:129-134` (`severityOfLevel`: 12
  crítica, 10 alta, 7 média), usada em `:212`, `:267` e `:316`; o nível gravado no achado em `:214`, `:269` e `:318`.
- Contratos: `packages/shared/src/findings.ts:185` (`ruleLevel` de 0 a 16) e
  `packages/shared/src/detection-coverage.ts:101` (`expected.level` da evidência do CI, de 0 a 16).
- Banco: `apps/api/prisma/schema.prisma:847` (`Finding.ruleLevel`) e `:1143` (`UnownedAlert.ruleLevel`); a fila sem dono
  grava o nível do motor em `src/alerts/alert-sync.ts:93`, `src/alerts/agent-alert-sync.ts:60` e
  `src/alerts/cloudwatch-alert-sync.ts:79`.
- Painel: `apps/web/src/features/findings/finding-detail.tsx:82` ("regra (nível N)").
- Cobertura: `apps/api/src/detection-coverage/inventory/repository-rules.ts:166` (pode virar achado = nível do XML
  acima do corte do sync).
- Na 5.0 não existe nível numérico: a regra tem severidade em palavra, e os níveis 4, 5 e 6 viram todos `low`.

### 4.2 O ID da regra como dado e como chave

- Banco: `VarChar(6)` em `apps/api/prisma/schema.prisma:846` (`Finding.ruleId`), `:784` (`AlertException.ruleId`),
  `:754` (`ScopedException.ruleId`) e `:1142` (`UnownedAlert.ruleId`); `VarChar(16)` em `:2481` (`WafBlock.ruleId`); e
  `:995` (`AlertCase.ruleIds`) é um array de texto, sem limite de tamanho no tipo (só o teto de itens, por CHECK na
  migration).
- Formatos `^\d{1,6}$`: `packages/shared/src/findings.ts:184`, `packages/shared/src/alert-exceptions.ts:29` e
  `packages/shared/src/scoped-exceptions.ts:72`; `^\d{1,7}$` em `packages/shared/src/detection-coverage.ts:62`.
- Chave do achado com a regra: `src/alerts/finding-draft.ts:172-183` (`wazuhFindingKey`) e `:291-297`
  (`agentFindingKey`).
- Chave do caso com a regra: `src/cases/case-key.ts:362` (`ruleOf`); amostras e filtros dos casos por regra em
  `src/cases/case-plan.ts:338`, `src/cases/case-read-store.ts:93-95` e `src/cases/case-sources.ts:71-90`.
- Exceções casam pela regra: `src/alerts/exception-match.ts:55` e `src/alerts/scoped-exception-match.ts:51`.
- Relatórios por regra: `packages/shared/src/reports.ts:583-599` e `:867-913`.
- O UUID da 5.0 não cabe em nada disso: daí o ID Verax congelado.

### 4.3 Tabelas de IDs do motor no código

Vão para o catálogo (passo 2 da ordem de migração).

| Onde                                                               | IDs                                                                                                            | Para quê                                                                            |
| ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `src/alerts/aws-rule-titles.ts:14-92`                              | 80252, 80254, 80255, 80443, 100202 a 100205, 100300 a 100350, 100400, 100401, 100500 a 100504, 100510 a 100512 | Título fixo do achado                                                               |
| `src/alerts/aws-mitre.ts:151-153`                                  | 80443                                                                                                          | ATT&CK que a regra de fábrica não tem                                               |
| `src/alerts/wazuh-alert.ts:39`                                     | 100400 e 100401                                                                                                | Identidade do achado da correlação dos flow logs                                    |
| `src/alerts/wazuh-alert.ts:47`                                     | 100510 a 100512                                                                                                | Identidade do achado da injeção barrada pelo WAF                                    |
| `src/alerts/severity-adjust.ts:276-279`                            | 100300 a 100302, 80254 e 80255                                                                                 | Login no console depois de falhas                                                   |
| `src/alerts/finding-store.ts:342-345`                              | 80254 e 80255                                                                                                  | A consulta da janela desse sinal                                                    |
| `src/aws/findings/finding-keys.ts:76-79`                           | 80301 a 80303 e 80305 a 80307                                                                                  | O GuardDuty lido pela API leva a regra de fábrica para dividir a chave com o bucket |
| `src/cases/case-key.ts:371`                                        | 80254 e 80255                                                                                                  | Caso de login no console                                                            |
| `src/cases/case-key.ts:377-386`                                    | 80443 e 100510 a 100512 (mais quatro do Cloudflare)                                                            | Caso por IP no WAF                                                                  |
| `src/cases/case-key.ts:406-413`                                    | 57 regras de fábrica de falha de login nos agentes                                                             | Caso pela rede de origem                                                            |
| `src/cases/case-key.ts:416`                                        | 23501 a 23508                                                                                                  | Vulnerabilidade nas instâncias                                                      |
| `src/cases/case-key.ts:418`                                        | 19000 a 19015                                                                                                  | Avaliação de configuração (SCA)                                                     |
| `src/cases/vulnerability-finding.ts:31-34`                         | 23501 a 23508                                                                                                  | A consulta dos riscos de vulnerabilidade                                            |
| `src/cases/case-titles.ts:60-67`                                   | Os de `AWS_RULE_TITLES`                                                                                        | Título do caso por regra                                                            |
| `packages/shared/src/finding-explanation.ts:1082-1094`             | 100300 a 100302, 80254, 80255, 100311 a 100313, 100329, 100322 e 100323                                        | A família da explicação do alerta                                                   |
| `packages/shared/src/scoped-exceptions.ts:58-70`                   | 100300 a 100324 e 80300 a 80309                                                                                | Exceção ampla proibida e exceção que exige o evento                                 |
| `apps/api/src/detection-coverage/inventory/repository-rules.ts:75` | 550, 553, 2902 e 19007                                                                                         | Regras de fábrica dos agentes que viram achado                                      |
| `detections/catalog/SC-0001.json` a `SC-0037.json`                 | As listas `rules`                                                                                              | Cenários da Cobertura de detecção                                                   |

### 4.4 Regras de fábrica que viram achado

- **AWS** (o sync só aceita `data.aws.source` `cloudtrail`, `guardduty`, `waf` e `vpc`), pelos níveis do
  `0350-amazon_rules.xml` da 4.14.9:
  - pelo bucket: 80250 (`AccessDenied` num evento da lista `aws-eventnames`, nível 5), 80252 (inalcançável na 4.14.9,
    seção 1.3), 80254, 80255, 80302, 80303, 80306, 80307 e 80443;
  - pela API do GuardDuty: 80301 a 80303 e 80305 a 80307, todas, qualquer que seja o nível;
  - **a 80250 vira achado (baixo) e não está no catálogo**: o título é a descrição em inglês do Wazuh. Entra no catálogo
    no passo 2;
  - as outras de nível 5 ou mais do arquivo (80328, 80352, 80353, 80367 a 80371, 80476, 80481, 80496 e 80497) são de
    serviços que o nó não lê (ALB, Macie, acesso ao S3, Config, Trusted Advisor e Inspector pelo módulo).
- **Agentes:** toda regra de fábrica de nível 7 ou mais. O código cita 61 por ID (as 57 de login, 550, 553, 2902 e 19007)
  e as faixas de vulnerabilidade e de SCA; as demais viram achado com o ID do motor, sem lista fechada (o caso 4 da regra
  de mapeamento). Quase todas as 57 de login são correlação do motor (seção 4.5).
- **CloudWatch Logs:** as regras genéricas do Wazuh de nível 7 ou mais que leem a linha da aplicação, também sem lista
  fechada.

### 4.5 Correlações de fábrica que viram achado (agentes)

A seção 1 é só das regras XML da Verax. Nos agentes, a força bruta é correlação das regras de fábrica, e a 5.0 não tem
`frequency` nem `if_matched_*`. Contado no ruleset da imagem `wazuh/wazuh-manager:4.14.9` fixada (as variáveis
`$MS_FREQ` e `$IMAPD_FREQ` valem 8):

- **As 57 regras de falha de login** (`HOST_LOGIN_RULES`, `src/cases/case-key.ts:406-413`, usada na chave do caso pela
  rede de origem em `:537`), todas de nível 10 ou 12:

  | Construção no 4.14.9                                                                                  | Regras                                                                                                                                                                                                                                                                             | Onde a base chega hoje                                                                                                |
  | ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
  | `frequency` sobre `if_matched_sid` de base nível 5 ou 6                                               | 41: 3357, 3651, 3910, 4386, 5551, 5712, 5720, 5763, 9351, 9403, 9750, 9751, 9820, 9951, 9952, 9953, 11251, 11306, 11451, 11510, 14251, 18156, 18157, 19152, 30310, 31316, 51007, 51011, 64033, 64109, 64110, 80102, 80140, 80506, 81904, 87202, 87302, 87503, 87602, 87610 e 88203 | Ao indexer (corte 5 do nó), mas não ao Postgres (corte 7 do sync dos agentes)                                         |
  | `frequency` sobre `if_matched_sid` de base nível 3 ou 4                                               | 3: 19153 (base 19113), 81710 (81709) e 85760 (85759)                                                                                                                                                                                                                               | A lugar nenhum: abaixo do corte do nó                                                                                 |
  | `frequency` sobre `if_matched_sid` de base nível 7                                                    | 2: 85006 (base 85005) e 85502 (85501)                                                                                                                                                                                                                                              | Ao Postgres, um achado por evento (como a 80254 para a 80255)                                                         |
  | `frequency` sobre o grupo `authentication_failed` (`if_matched_group`)                                | 2: 40111 (12 em 160 s do mesmo endereço) e 60204 (8 em 240 s do mesmo `win.eventdata.ipAddress`)                                                                                                                                                                                   | As do grupo de nível 5 e 6, a maioria, ao indexer; as de 7 ou mais, ao Postgres                                       |
  | `if_matched_sid` sem contagem                                                                         | 1: 9551 (base 9501, nível 5, do mesmo endereço)                                                                                                                                                                                                                                    | Ao indexer                                                                                                            |
  | Sequência: `if_group` `authentication_success` depois de `if_matched_group` `authentication_failures` | 1: 40112 (nível 12, falhas e depois sucesso do mesmo endereço em 240 s)                                                                                                                                                                                                            | As falhas são as correlações de nível 10 acima, que viram achado; o sucesso (nível 3 na maioria) não chega ao indexer |
  | Sem estado                                                                                            | 7: 2502, 11109, 11210, 18170, 18171, 60195 e 60196                                                                                                                                                                                                                                 | Um evento basta                                                                                                       |

- **As demais:** fora do `0350-amazon_rules.xml`, o ruleset tem 187 regras de nível 7 ou mais com `frequency` ou
  `if_matched_*` (as 50 acima incluídas). Qualquer uma que dispare num agente, ou numa linha do CloudWatch Logs, vira
  achado pelo caminho genérico, sem lista no código.

Destino: a decidir pelo responsável antes da 5.0 ("Correlação no produto" na ARQUITETURA; a proposta é a correlação
no produto para a família de falha de login, com as bases lidas por um corte próprio por grupo). Até lá, ficam no motor,
e o adaptador só traduz o ID.

## 5. Coleta pelo módulo aws-s3

Na 5.0, o manager recusa `<wodle>` e o módulo passa ao agente. Tudo aqui sai com o coletor próprio.

- Lista das fontes e configuração do manager: `src/aws/wazuh-sources.ts`, `src/cli/wazuh-sources.ts`,
  `src/aws/wazuh-config.ts:236` e `scripts/render-manager-config.py` (seção 2.3); os estados em
  `packages/shared/src/aws-wazuh-sources.ts`.
- Marcadores e saúde da leitura: `src/aws/wazuh-progress.ts:87`, `src/aws/wazuh-source-health.ts:123` e `:284`,
  `scripts/export-aws-progress.py` e `infra/node/bin/wazuh-progress.sh`.
- Aplicação no nó: `infra/node/bin/wazuh-apply.sh`.
- Medidor de volume: `src/usage/wazuh-usage.ts` e `src/usage/wazuh-stats.ts` (seção 3). Só a parte da AWS sai com o
  coletor; a dos agentes fica no analysisd até a 5.0. A medição na origem da célula (`src/usage/aws-volume.ts`, CE-09:
  o tamanho descompactado dos objetos do CloudTrail, do GuardDuty e do WAF) não depende do módulo e não sai; ela mede
  outra base (com o tráfego que o módulo descarta, sem flow logs nem CloudWatch Logs), e a cobrança só troca de base por
  decisão do responsável ("Coleta própria da AWS" na ARQUITETURA).
- Saúde da ingestão da AWS (`IngestHealth`, o aviso `aws_ingestion_stalled` e a Torre): pelo contador de eventos do
  módulo no analysisd (seção 3). Passa ao coletor fonte por fonte, na mesma virada da cobrança.
- Conferência de fonte parada: `src/aws/wazuh-stall-probe.ts` (`S3StallProbe`, ligado em `src/worker.ts:553-557`), que
  confere no bucket se há objeto novo que o Wazuh não leu há mais de 2 h. O coletor sabe isso pelos próprios marcadores.
- Credenciais do módulo: `src/cli/aws-sessions.ts` (o CLI `aws-sessions`, que monta o arquivo `credentials` dos
  profiles do manager fora da GCP), `infra/node/bin/aws-token.sh` com `infra/node/systemd/wazuh/verax-aws-token.timer`
  e `verax-aws-token.service` (grava o token do Google, ou as sessões do `aws-sessions`, na pasta
  `/run/verax/wazuh-aws`, criada em `infra/node/bin/start.sh:68`), e as montagens `infra/node/compose.wazuh.yaml:111`
  (o gerador escreve os profiles) e `:218` (o manager lê em `/root/.aws`, só leitura). Saem quando a última fonte deixar
  o `<wodle>`: senão, o nó segue gerando sessão da AWS em disco para um manager que já não lê nada.
- Avisos da coleta pelo módulo: `CloudAccount.collectionError` (`apps/api/prisma/schema.prisma:385-388`,
  `aws_token_stale` e `wazuh_apply_failed`), gravado em `src/aws/wazuh-config.ts:306-312` e lido em
  `src/aws/wazuh-source-health.ts:114` e `:132` e `src/aws/onboarding/onboarding-state.ts:238` (o inventário o ignora,
  `src/inventory/inventory-job.ts:49-53`). Sai junto com as credenciais; o coletor tem os erros dele por fonte.
- Dono do alerta do CloudWatch Logs: `src/alerts/cloudwatch-ownership.ts`.

## 6. A lista "não fazer" hoje

- **Agente:** instalado do pacote oficial, com o SHA-512 publicado pela Wazuh conferido e sem repositório novo
  (`apps/web/src/pages/agents-page.tsx:221-222` e `apps/web/src/features/agents/install-commands.ts`). Nenhum fork nem
  troca de nome no repositório. Conforme.
- **API que some na 5.0:** um uso de produção, a tarefa `wazuh-usage` (`/manager/daemons/stats`, seção 3), anterior à
  regra, que mede o volume e a saúde da ingestão da AWS. Os dois saem com o coletor próprio (passos 6 a 8); a leitura só
  para em nó sem agente, e com agente fica até a 5.0.
- **Migração do indexer:** nenhum código conta com ela; o histórico de referência é o Postgres.
- **Marca:** o painel cita o Wazuh só de forma descritiva (`apps/web/src/pages/agents-page.tsx:47`, `:124` e `:221`;
  `apps/web/src/features/detections/tower-collection.ts:8` e `:11`; `apps/web/src/features/detections/situation-strip.tsx:593`
  e `:650`; `apps/web/src/features/findings/finding-detail.tsx:50`). O site fica em outro repositório e pede a mesma
  conferência.
- **Correlação nova no XML:** as 7 de hoje estão na seção 1.1; nenhuma nova entra. As de fábrica que viram achado nos
  agentes estão na seção 4.5.
