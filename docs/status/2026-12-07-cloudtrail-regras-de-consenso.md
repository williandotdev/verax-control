# Regras de CloudTrail do consenso de mercado ⚠️ altera `infra/` (regras do Wazuh do nó e pipeline dos alertas no indexer) (07/12/2026)

- **Por quê:** a pesquisa de 04/12/2026 cruzou as regras de CloudTrail de 12 fontes públicas e mostrou eventos de
  consenso que o produto não tinha; oito deles nem chegam à regra-base de fábrica do Wazuh (80202), porque não estão na
  lista `aws-eventnames` (`UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `GetSecretValue`, `ScheduleKeyDeletion`,
  as do Bedrock...). As regras novas são filhas da 80200 e os veem.
- **Regras** (`infra/wazuh/config/manager/rules/verax_aws_critical_rules.xml`, 100325 a 100350): trilha alterada e
  seletores que deixam de gravar gerenciamento ou escrita; AWS Config parado ou apagado; flow logs apagados; plano do
  GuardDuty desligado; usuário IAM criado; senha de console criada ou trocada; chave de acesso criada para outro usuário;
  política inline em usuário ou grupo; MFA desativado (e pela root); provedor SAML criado ou alterado; chave do KMS
  agendada para exclusão ou desligada; bloqueio de acesso público do S3 desligado (conta e bucket); user data de
  instância trocado; segredos e parâmetros cifrados lidos em massa por pessoa ou chave de longa duração; e o abuso do
  Bedrock (liberação de modelos e muitas invocações com credencial de usuário fora do console, registro das invocações
  desligado, guardrail apagado e chave de API criada). Tabela, escopo das identidades e o que ficou de fora em `docs/ARQUITETURA.md`,
  "Regras de CloudTrail do consenso de mercado".
- **Contagens no motor (exceção declarada):** 100342 (10 leituras de segredo em 5 min, a última de um segredo diferente
  das 9 anteriores), 100344 (20 parâmetros cifrados em 5 min) e 100350 (200 invocações em 10 min), da mesma conta e da
  mesma identidade, sem `ignore`. A base de cada uma fica no nível 3, abaixo do corte do nó: leitura de segredo e
  invocação de modelo são eventos comuns e não viram alerta. A decisão de 04/12/2026 manda a correlação nova para o
  produto; estas três ficam no XML até o coletor próprio do CloudTrail, registradas no inventário com o destino, e a
  lista "não fazer" da arquitetura diz a exceção.
- **Ajustes da revisão do PR:**
  - **100326:** o ramo dos seletores avançados nunca casava num registro real. A procura por `"Management"` ia até o fim
    do evento, e todo evento de gerenciamento traz `"eventCategory": "Management"`. Agora ela fica só dentro do valor de
    `advancedEventSelectors` (chaves e colchetes balanceados), e os eventos do `test-rules.sh` passaram a trazer o
    `eventCategory`, como o registro real.
  - **Bedrock (100345, 100349 e 100350):** a regra descartava todo `accessKeyId` ASIA, e um `sts:GetSessionToken` (ou
    `GetFederationToken`) com a chave roubada a evitava. Agora contam `IAMUser` e `FederatedUser`, e só a sessão do
    console (`"sessionCredentialFromConsole": "true"`) fica de fora.
  - **100342:** a semântica real ficou escrita no XML, na arquitetura, no inventário e no SC-0029, com testes. O
    `different_field` não conta segredos distintos: 9 leituras de um segredo e 1 de outro alertam. O título passou a
    "Muitas leituras de segredos em pouco tempo".
  - **`previous_output` fora do indexer:** todo alerta de contagem do Wazuh traz o log inteiro de até 10 eventos de base
    no `previous_output`, e o Wazuh 4.x não tem opção para não gravá-lo. O `configure-indexer.sh` troca o pipeline que o
    filebeat usa (`filebeat-7.10.2-wazuh-alerts-pipeline`) por um invólucro que roda o pipeline do módulo, copiado da
    imagem do manager, e tira o campo. O `final_pipeline` do índice não roda depois do redirecionamento do
    `date_index_name` no OpenSearch 2.19.6 (conferido num indexer avulso da imagem 4.14.9; a 4.14.11 do manager traz o
    mesmo pipeline do módulo e o mesmo filebeat). Vale para todas as contagens do nó (as do CloudTrail, as correlações
    por conta, os flow logs, os logs das aplicações e o WAF), e o `ci-test.sh` confere o caminho inteiro.
- **Catálogo:** as regras que viram achado em cenários existentes (SC-0003, SC-0005, SC-0006, SC-0007, SC-0010 e
  SC-0011) e em quatro novos: SC-0029 (leitura de segredos em massa), SC-0030 (abuso de modelos no Bedrock), SC-0031
  (user data alterado) e SC-0032 (política inline em usuário ou grupo). Todos em `em_teste`. MITRE só com técnicas que o
  banco MITRE do Wazuh 4.14.9 conhece (T1555 e T1496 no lugar das subtécnicas de nuvem de 2023 e 2024).
- **Títulos** fixos em português em `apps/api/src/alerts/aws-rule-titles.ts` (inclusive das três bases de nível 3, que
  nunca viram achado).
- **Explicação do alerta** (`packages/shared/src/finding-explanation.ts`): sem a alteração gravada, qualquer
  `Modify...Attribute` caía na família de snapshot, e o user data trocado (100340) seria explicado como compartilhamento
  de snapshot; agora só os quatro eventos de compartilhamento. `UpdateTrail` e `PutEventSelectors` ganham a família do
  CloudTrail e a 100329 a do GuardDuty.
- **Licenças:** a lógica foi escrita da semântica dos eventos da AWS; nenhum texto de regra do Sigma (DRL 1.1) ou da
  Elastic (ELv2) foi copiado, e nada foi portado de fonte Apache ou MIT, então não há arquivo de avisos.
- **Arquivos:** `infra/wazuh/config/manager/rules/verax_aws_critical_rules.xml`, `infra/wazuh/scripts/test-rules.sh`,
  `infra/wazuh/scripts/configure-indexer.sh`, `infra/wazuh/scripts/ci-test.sh`, `infra/wazuh/README.md`,
  `apps/api/src/alerts/aws-rule-titles.ts`, `packages/shared/src/finding-explanation.ts` e o teste dela,
  `detections/catalog/SC-0003.json`, `SC-0005.json`, `SC-0006.json`,
  `SC-0007.json`, `SC-0010.json`, `SC-0011.json` e `SC-0029.json` a `SC-0032.json` (novos), `docs/ARQUITETURA.md`,
  `docs/inventario-do-motor.md` e `docs/STATUS.md`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **IAM e CloudFormation:** nada (as chamadas lidas já estão na
  trilha do cliente; a leitura não muda).
- **Testes:** `scripts/test-rules.sh` no `wazuh-logtest` da imagem 4.14.9: 361 verificações, 0 falhas (com os casos da
  revisão: eco da resposta e seletores avançados na 100326, sessão de `GetSessionToken` e usuário federado no Bedrock, 9
  leituras de um segredo e 1 de outro e segredos alternados na 100342); o invólucro do pipeline num indexer avulso da
  imagem 4.14.9 (OpenSearch 2.19.6): o alerta de contagem passa pelo pipeline do módulo, cai no
  `wazuh-alerts-4.x-<data>` e chega sem o `previous_output`, e o `final_pipeline` do índice não roda depois do
  redirecionamento; a imagem 4.14.11 do manager traz o mesmo pipeline do módulo, o mesmo filebeat (7.10.2) e as mesmas
  opções de regra; `shellcheck` sem avisos em `configure-indexer.sh`, `ci-test.sh` e `test-rules.sh`; API (`src/alerts`,
  `src/cases`, `test/alerts` e `test/detection-coverage`, Postgres descartável): 28 arquivos e 697 testes passando, com
  limite de tempo maior (o teste de fingerprint do catálogo leva 84 s no Windows); `typecheck` da API sem erros. Da
  rodada anterior, sem mudança depois: `packages/shared` inteiro (839 testes) e `finding-explanation.test.tsx` do
  painel. Depois de mesclar a main até o #287: API (`src/alerts`, `src/cases`, `src/detection-coverage`, `test/alerts` e
  `test/detection-coverage`, Postgres 18 descartável) com 30 arquivos e 713 testes passando. Depois de mesclar até o
  #292 (sem cópia de log bruto, testes sem Docker): os mesmos caminhos no projeto `unit` do Vitest, sem banco e sem
  Docker, com 30 arquivos e 761 testes passando; `typecheck` da API sem erros; os 140 testes Python de
  `infra/wazuh/tests` (com o `test_raw_log_guard.py` da main); `shellcheck -x -S style` sem avisos nos três scripts. No
  CI dos commits das mesclagens até o #287 (Wazuh 4.14.11), o `test-rules.sh` passou (361 e depois 363 verificações, 0
  falhas) e o `ci-test.sh` passou com as verificações do invólucro. A suíte inteira da API, os testes de navegador, o
  `test-rules.sh` e o `ci-test.sh` depois do #292 ficam para o CI.
- **Riscos:** com mais de um seletor básico, um só sem gerenciamento já dá a 100326; nos seletores avançados, um texto
  `"Management"` em qualquer ponto deles (até no nome de um seletor) basta para a 100326 não casar, e o seletor de
  gerenciamento só de leitura (`readOnly` igual a `true`) ainda não casa; o `different_field` do Wazuh não conta
  segredos distintos (2 segredos bastam, e um script que lê um segredo sem parar alerta a cada leitura de um segundo que
  venha depois de mais 9 do primeiro); as contagens são pela chegada ao analysisd; a exceção ampla segue proibida só nas
  100300 a 100324; o `previous_output` continua no `alerts.json` do manager (arquivo de passagem que o filebeat lê) e
  nos diários compactados dele, que saem com mais de 3 dias, e os documentos indexados antes desta versão saem com a
  retenção do índice deles (7 dias; 30 nos índices de antes de 04/12/2026); o ID do pipeline leva a versão do filebeat
  da imagem (7.10.2), e uma versão nova derruba o `ci-test.sh` até o ID ser acertado.
- **A decidir:** se as três contagens ficam no XML: o `CLAUDE.md` mesclado na main depois de este PR abrir (#281) põe
  "correlação nova no XML" (`frequency`, `different_*` e companhia) na lista "Não faça", e a 100342, a 100344 e a 100350
  são a exceção declarada aqui (pede o OK do responsável, ou saem do PR e o SC-0029 e o SC-0030 ficam sem a contagem até
  o coletor próprio do CloudTrail); se a exceção ampla também fica proibida nas 100325 a 100350 (pede migration no CHECK
  do banco); se o `previous_output` no `alerts.json` do manager e nos diários dele (até 3 dias) é aceitável até o
  coletor próprio do CloudTrail; "IP novo" no Bedrock, a contagem de segredos distintos e as regras que pedem memória
  por identidade (`GetCallerIdentity`, primeira chamada de uma chave), no coletor próprio do CloudTrail. Da revisão,
  ficaram para depois os dois pontos de gravidade baixa: o `ModifyInstanceAttribute` na forma `attribute` igual a
  `userData` (a 100340 só casa a chave `userData`) e a faixa da exceção ampla.
