# Retenção de dados: prazos e o texto da Privacidade e do DPA

_(fase 2, PR-20.)_ Apoio para quem escreve a Privacidade e o DPA, que o responsável publica no console
([`runbooks/console-do-responsavel.md`](runbooks/console-do-responsavel.md), seção 8) e o site mostra. Os prazos abaixo são os do código e da infraestrutura deste repositório; quando um deles mudar, este
arquivo muda junto. O desenho do expurgo está em [`ARQUITETURA.md`](ARQUITETURA.md), "Expurgo do histórico".

## Prazos de um nó de cliente

| Dado                                                                      | Onde fica               | Prazo                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | De onde vem                                                                                                          |
| ------------------------------------------------------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| Achados, incidentes, comentários e postura (o histórico)                  | banco do nó             | o histórico do plano: 90 dias no Essencial, 365 no Profissional, o contratado no Enterprise; contados da última atividade                                                                                                                                                                                                                                                                                                                                                | `packages/shared/src/plans.ts` e o expurgo diário (`apps/api/src/retention/`)                                        |
| Evento do alerta, enxuto e mascarado (o detalhe do achado)                | banco do nó             | com o achado (o histórico do plano); o log bruto nunca é guardado                                                                                                                                                                                                                                                                                                                                                                                                        | `Finding.alertEvent`, gravado na chegada (`apps/api/src/alerts/alert-event.ts`)                                      |
| Alerta do Wazuh (a fila da sincronização)                                 | índice do Wazuh no nó   | 7 dias (teto); sem snapshot. Os índices que já existiam na atualização (04/12/2026) seguem os 30 dias com que nasceram até sair, o prazo para o worker gravar o evento enxuto nos achados de antes                                                                                                                                                                                                                                                                       | política ISM (`ALERT_RETENTION_DAYS`, `infra/wazuh/scripts/configure-indexer.sh`)                                    |
| Alerta do Wazuh em arquivo                                                | disco do manager no nó  | o arquivo do dia; os compactados, 3 dias                                                                                                                                                                                                                                                                                                                                                                                                                                 | `infra/node/bin/wazuh-alerts-cleanup.sh` (timer diário)                                                              |
| Trilha de auditoria                                                       | banco do nó             | 13 meses, ou o histórico do plano se for maior                                                                                                                                                                                                                                                                                                                                                                                                                           | expurgo diário                                                                                                       |
| Inventário (retratos das contas)                                          | banco do nó             | 30 dias; o retrato mais recente de cada conta fica                                                                                                                                                                                                                                                                                                                                                                                                                       | expurgo diário                                                                                                       |
| Evidência dos ataques web (logs do ALB)                                   | banco do nó             | os agregados (contagens, caminhos mascarados e endereços IP de quem atacou), com o achado; as amostras mascaradas e os ponteiros para o bucket do cliente, 30 dias da última atividade                                                                                                                                                                                                                                                                                   | expurgo diário (`FindingEvidence`)                                                                                   |
| Tráfego web por país (o mapa)                                             | banco do nó             | 48 h em intervalos de 5 minutos (mais até uma hora; com a leitura desligada, até um dia) e 35 dias por hora; só contagens por país, nunca IP                                                                                                                                                                                                                                                                                                                             | a tarefa `web-logs`, de hora em hora, e o expurgo diário (`WebTrafficSlot`, `WebTrafficHour`)                        |
| Tráfego web por endereço IP (os relatórios do balanceador)                | banco do nó             | 35 dias por hora; o endereço IP (o IPv4 ou o /64 do IPv6) é dado pessoal: só para os relatórios do balanceador e a análise do que está fora do padrão (segurança do serviço do cliente). Só contagens, até 5 rotas mascaradas, até 3 famílias de user agent, a primeira e a última vez e estimativas de distintos; por hora, só os 100 maiores por requisições e os 50 maiores por suspeita de cada balanceador; CDN e proxy numa linha só, sem IP; nunca a linha do log | a tarefa `web-logs`, de hora em hora (o corte), e o expurgo diário (`WebAddressHour`)                                |
| Objetos do log do ALB já lidos e o resumo do dia                          | banco do nó             | 10 dias (o hash do objeto, nunca o nome); o resumo, com os endereços IP de quem varreu (e as contagens da observação e a linha de base por rota do abuso de API, sem endereço: 8 dias por hora, 30 dias do que é conhecido), até 3 dias parado                                                                                                                                                                                                                           | expurgo diário (`WebLogObject`, `WebEngineState`)                                                                    |
| Configuração dos ataques web (faixas confiáveis, rotas, modo, estimativa) | banco do nó             | enquanto o balanceador existir no nó (a fonte confiável de todos os balanceadores, até o cliente removê-la); a vencida fica na lista, sem valer                                                                                                                                                                                                                                                                                                                          | o próprio cliente, ou a exclusão da conta (`WebTrustedSource`, `WebRoute`, `WebSourceSettings`, `WebSourceEstimate`) |
| Histórico do cliente ("novo para este cliente")                           | banco do nó             | 90 dias da última vez que cada valor foi visto; só o país e a rede (ASN) dos logins no console e resumos SHA-256 do usuário e do User-Agent                                                                                                                                                                                                                                                                                                                              | expurgo diário (`TenantBaseline`)                                                                                    |
| Inteligência compartilhada (a lista de indicadores da Verax)              | banco do nó             | a última lista aceita (uma linha): cada indicador vale até 30 dias da última confirmação, a lista inteira 7 dias; apagada quando a Verax desliga; sem dado de cliente                                                                                                                                                                                                                                                                                                    | a sincronização com o plano de controle (`ControlPlaneSync.sharedIntel`)                                             |
| Sessões, links de acesso e tentativas de login                            | banco do nó             | um dia depois de vencidos                                                                                                                                                                                                                                                                                                                                                                                                                                                | expurgo diário                                                                                                       |
| Backups do banco                                                          | bucket de backups do nó | 90 dias, mais 7 de exclusão reversível e o assíncrono do ciclo de vida (até cerca de 99 dias; seção abaixo)                                                                                                                                                                                                                                                                                                                                                              | `infra/gcp/modules/node/backups.tf`                                                                                  |
| Snapshots do disco                                                        | projeto do nó           | 7 dias                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | perfil `standard` em `infra/gcp/modules/node/node.tf`                                                                |
| Cópias locais do backup                                                   | disco do nó             | 2 dias                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | `infra/node/bin/backup.sh`                                                                                           |

As telas seguem o mesmo histórico: os filtros de período de achados, auditoria e relatórios vão até o histórico do
plano (12 meses no Profissional), e o detalhe do achado avisa que o evento do alerta traz só os campos que o explicam,
mascarados, e que o log bruto fica na conta de origem: a Verax não guarda cópia (`docs/ARQUITETURA.md`, "Sem cópia de log
bruto").

## Inteligência compartilhada no plano de controle

Os indicadores que o nó gerenciado de um cliente manda (o IP de origem dos alertas encerrados como ataque confirmado
num incidente, as famílias de ferramenta e os dias) ficam no plano de controle sob o cliente
(`tenants/{id}/nodeSync/sharedIntel`), trocados a cada sincronização, apagados quando a inteligência compartilhada é
desligada e com o cliente na exclusão (`deletion.node_sync`). A lista publicada (`sharedIntel/current`) não tem cliente
nenhum: quantos clientes confirmaram cada indicador e os dias, trocada de hora em hora e apagada quando a inteligência
compartilhada é desligada; cada indicador sai 30 dias depois da última confirmação. O texto proposto para os Termos e o DPA
está em `docs/rascunhos/inteligencia-compartilhada-termos-dpa.md` (rascunho, não publicado).

## Eliminação nos backups: o prazo real e a frase do site

_(revisto no CP-11, que resolveu a contradição com `ARQUITETURA.md` que o PR-20 deixou anotada.)_

De onde sai o prazo, com D o dia em que o dado saiu do banco do nó:

- o último backup com o dado é o daquele dia ou do anterior (um por dia, às 06:30 UTC, `verax-backup.timer`); cada
  backup é um objeto novo (`postgres/verax-<data>.dump`), nunca sobrescrito;
- o bucket apaga o backup quando ele faz 90 dias (`lifecycle_rule` com `age = 90`). O bucket é versionado: o backup vira
  versão não corrente, e a mesma regra a apaga na passada seguinte do ciclo de vida, porque ela não tem `with_state`
  (vale para a versão viva e para a não corrente) e a idade conta da criação (a documentação do Cloud Storage: "the age
  of an object is unaffected by the object becoming a noncurrent version");
- a regra `days_since_noncurrent_time = 30` não é a que vale aqui: ela só pegaria um objeto sobrescrito, e mesmo então
  só encurtaria. Por isso a conta de "cerca de 120 dias" que estava em `ARQUITETURA.md` estava errada, e o texto de lá
  foi corrigido;
- o objeto apagado fica 7 dias na exclusão reversível (`soft_delete_policy`, 604.800 s) e então some;
- o ciclo de vida do Cloud Storage é assíncrono e o Google não garante prazo ("your applications shouldn't rely on
  lifecycle actions occurring within a certain amount of time"); na prática, até cerca de um dia por passada, e são
  duas (a versão viva vira não corrente; a não corrente é apagada).

**Prazo real: 90 + 7 dias, mais o atraso do ciclo de vida: cerca de D + 99, nunca D + 120.** D + 97 é o valor nominal,
sem folga nenhuma. Antes disso já venceram os snapshots do disco (7 dias no nó de cliente) e as cópias locais (2 dias).

Frase recomendada para a Privacidade e o DPA (com folga sobre o assíncrono do Google):

> Os dados apagados da plataforma, como os que passam do prazo de histórico do plano, são eliminados também dos
> backups em até 100 dias, contados do dia em que saíram da base de dados.

Se a Verax preferir manter "D + 97" no site, a saída é encurtar a regra do bucket para `age = 88` (88 + 7 + 2 = 97), o
que muda a retenção de backups de todo nó que usa o módulo (inclusive o da Verax e a homologação) e precisa de um PR
próprio; o CP-11 não mudou a retenção. O ensaio geral (PR-21) confere no bucket de homologação, com
`gcloud storage ls --all-versions --soft-deleted gs://<bucket>/postgres/`, quanto tempo o ciclo de vida leva de fato.

## Cancelamento do cliente

Segue a "Exclusão em dois tempos" de `ARQUITETURA.md`, com os prazos contados do cancelamento (D):

| Quando                      | O que sai                                                                                                                                                                                                                                                                              |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D (cancelamento)            | A VM para (o banco, o Wazuh e o túnel saem do ar; nada mais é coletado nem guardado em backup)                                                                                                                                                                                         |
| até D + 30                  | Exportação sob pedido: o responsável gera um link de 24 h para um backup                                                                                                                                                                                                               |
| D + 30 (ou antes, a pedido) | Exclusão 1: a VM, o disco (o banco), os snapshots do disco, o índice do Wazuh, o túnel, o painel, os cofres de senha; o e-mail do admin sai do cadastro do plano de controle. Fica o bucket de backups (só os backups do banco, que vencem sozinhos) e a chave do cofre de credenciais |
| D + 97                      | Exclusão 2: a chave do cofre de credenciais é destruída (as credenciais da nuvem do cliente que estiverem num backup não se abrem mais) e o bucket de backups é apagado, se a retenção já o esvaziou (senão, uma tentativa por dia)                                                    |
| até cerca de D + 99         | As últimas cópias dos backups saem da exclusão reversível do bucket (o último backup é do dia do cancelamento: 90 + 7 dias, mais o assíncrono do ciclo de vida)                                                                                                                        |
| 5 anos                      | Ficam no plano de controle, por obrigação fiscal: razão social, CNPJ, o identificador do cliente na Stripe, as faturas, o que foi contratado e o aceite dos Termos, da Privacidade e do DPA (versões e data)                                                                           |

O `delete-now` do responsável (o cliente pediu a eliminação antes) adianta a Exclusão 1, mas não a 2: os backups já
gravados saem pela retenção do bucket, contada do último backup. Se a VM não parar no cancelamento (uma falha que gera
alerta), a Exclusão 1 a destrói em D + 30, e o último backup pode ser de até D + 30.

## Cancelamento na célula (SIEM Cloud) _(a construir, CE-03 e CE-16)_

O cliente do SIEM Cloud divide a célula com outros (`ARQUITETURA.md`, "Célula compartilhada (Plataforma)"), então a VM
continua no ar depois do cancelamento e o calendário acima não serve: com os dados até D + 30 e backups de 90 dias, a
última cópia viveria até cerca de D + 129. Na célula, os dados do cliente saem do banco em D + 1, e o bucket de backups
da célula guarda 85 dias (`backup_retention_days` do módulo, só no ambiente da célula):

| Quando                         | O que sai                                                                                                                                                                                                                                         |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| D (cancelamento)               | Nada sai ainda: o acesso cai (sessões revogadas, login recusado), toda coleta do cliente para e a célula grava a exportação do cliente (as tabelas dele, sem segredo) no bucket de exportações da célula                                          |
| D + 1 (com a exportação feita) | Os dados do cliente saem do banco da célula (achados, incidentes, comentários, auditoria, contas, credenciais, postura, inventário, uso, usuários e o próprio cadastro); depois, a conta de serviço dele, os cofres, os tópicos, o DNS e o painel |
| até D + 30                     | Exportação sob pedido: o responsável gera um link de 24 h para a exportação do cliente; o plano de controle a apaga em D + 30, e o ciclo de vida do bucket (31 dias) é o limite                                                                   |
| até cerca de D + 95            | As últimas cópias dos backups da célula com o cliente saem (o último backup com ele é de D + 1: 85 + 7 dias, mais o assíncrono do ciclo de vida). Os snapshots (7 dias), o índice do Wazuh (7 dias) e o Pub/Sub (7 dias) já saíram                |
| D + 97                         | Com a chave do cofre por cliente (CE-22), as versões dela são destruídas; até lá, a chave é a da célula, e as credenciais do cliente num backup saem com o próprio backup                                                                         |
| 5 anos                         | O mesmo registro fiscal do plano de controle do nó dedicado                                                                                                                                                                                       |

A frase recomendada para a Privacidade e o DPA ("em até 100 dias") vale também na célula, com folga maior. O que muda
para o cliente é o prazo da exportação (o arquivo de D, e não um backup à escolha) e o que o DPA e os Termos dizem do
raio de impacto da célula.

O histórico do plano (a primeira linha de "Prazos de um nó de cliente") passou a ser o do plano **de cada cliente**
(`TenantPlan`, CE-02): no nó dedicado, o mesmo do `node.conf`; na célula, o que o plano de controle gravou para o
cliente. A carência de 30 dias quando o prazo diminui também é por cliente.

## Plano de controle: os registros de acesso (Marco Civil)

O site de contratação (`conta.veraxsistemas.com.br`) e o console do responsável rodam no Cloud Run do projeto do plano
de controle. Os registros de acesso a essas aplicações (data e hora, IP de origem, endereço e resposta de cada
requisição: os logs de requisição do Cloud Run) e os logs dos serviços ficam no bucket `_Default` do Cloud Logging do
projeto por **185 dias** (6 meses com folga, o Marco Civil da Internet, art. 15), não os 30 do padrão da GCP:
`log_retention_days` em `infra/gcp/envs/control-plane/logging.tf`, que não aceita menos de 185. Depois disso, o Cloud
Logging os apaga sozinho. Os logs de auditoria de administração e de eventos de sistema da GCP (bucket `_Required`)
seguem os 400 dias fixos do Google e não têm dado de quem visita o site.

Nos nós (dedicado e célula), os acessos ao painel (entrada, saída, segundo fator, troca de senha), com o IP, ficam na
trilha de auditoria do banco do nó (13 meses ou mais, a tabela acima); os contêineres do nó não mandam log de requisição ao Cloud Logging (os logs do Docker ficam no
disco da VM, rotacionados), então o Cloud Logging do projeto dos nós não guarda registro de acesso de cliente e o prazo
dele não mudou.

Frase sugerida para a Privacidade: "Guardamos os registros de acesso ao site e às nossas aplicações (data, hora e
endereço IP) por 6 meses, como exige o Marco Civil da Internet (Lei 12.965/2014, art. 15), e os apagamos depois."

Fora destas frases:

- **Logs na origem:** o que fica na nuvem do cliente (CloudTrail, buckets, auditoria da GCP, do Cloudflare) segue a
  retenção configurada pelo próprio cliente; o nó só lê. Vale também para os logs de acesso do load balancer: o nó analisa
  as linhas e não guarda nenhuma. Os endereços IP dos visitantes do cliente são tratados na memória do nó, e só ficam no
  banco os de quem atacou (na evidência e no achado) ou varreu (no resumo do dia): o DPA precisa dizer isso antes de a
  fonte ser ligada para um cliente.
