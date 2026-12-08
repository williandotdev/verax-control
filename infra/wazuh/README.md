# Wazuh do Verax Control

Bundle do Wazuh single-node (manager e indexer 4.14.11, sem dashboard). Roda em dois lugares:

- **Nó de cliente na GCP (perfil `standard`, fase 2):** o caminho atual. O `infra/node/compose.wazuh.yaml` sobe o
  Wazuh no mesmo projeto do Compose da aplicação, com a configuração e os scripts daqui, que o `deploy.sh` do nó
  copia para o pacote e o `install.sh` instala em `/opt/verax/wazuh`. O `start.sh up` do nó faz a sequência (seção
  "Nó de cliente").
- **EC2 da AWS (legado):** `docker-compose.yml`, `scripts/deploy.sh` e `scripts/bootstrap-host.sh`, que o Terraform de
  `infra/terraform/modules/wazuh` envia por um bucket privado. Fora do caminho atual (`docs/ARQUITETURA.md`); as
  seções marcadas "EC2" valem só para ele.

| Arquivo                            | Papel                                                                                               |
| ---------------------------------- | --------------------------------------------------------------------------------------------------- |
| `config/`                          | Configuração do manager (`ossec.conf` e regras locais) e do indexer.                                |
| `scripts/init-certs.sh`            | Emite os certificados TLS com uma CA própria, uma vez.                                              |
| `scripts/init-security.sh`         | Gera os usuários internos do indexer com o hash das senhas.                                         |
| `scripts/security-admin.sh`        | Aplica a configuração de segurança no indexer (securityadmin).                                      |
| `scripts/configure-indexer.sh`     | Retenção, 1 shard por índice de alertas e snapshot diário.                                          |
| `scripts/render-manager-config.py` | Gera o `ossec.conf` do manager e os arquivos da AWS a partir das contas.                            |
| `scripts/lib-passwords.sh`         | Formato, geração e conferência das senhas.                                                          |
| `scripts/smoke-test.sh`            | Verificações de segurança, no fim de toda subida.                                                   |
| `scripts/test-agents.sh`           | Agentes nas instâncias do cliente: manager avulso, sem rede (opcional, desligado).                  |
| `scripts/test-rules.sh`            | Regras locais da AWS no `wazuh-logtest`: correlações por conta, papel de leitura e regras críticas. |
| `scripts/test-aws-profile.sh`      | Profiles da AWS sem chave no boto3 da imagem, sem rede (a troca no STS interceptada).               |
| `scripts/ci-test.sh`               | Teste de ponta a ponta do nó: instalação, rotação de senha, verificações e atualização.             |
| `docker-compose.yml`               | EC2: os dois serviços, mais os jobs de inicialização. Imagens fixadas por digest.                   |
| `scripts/deploy.sh`                | EC2: sobe ou reaplica a stack.                                                                      |
| `scripts/bootstrap-host.sh`        | EC2: disco de dados, Docker, senhas do Secrets Manager e deploy.                                    |

## O que muda em relação ao single-node oficial

- **Nenhuma senha padrão.** As senhas de `admin` (indexer), `wazuh_filebeat` (o filebeat do manager), `wazuh-wui`
  (API do manager), `verax_api_read` (leitura da API do Verax Control) e, no nó, `verax_stats` (o medidor do worker na
  API do manager, só `manager:read`) são geradas no nó pelo `install.sh` (no EC2, pelo Terraform, no Secrets Manager;
  o EC2 não tem o `verax_stats`).
- **A API do manager com a CA própria.** O `scripts/manager-api-tls.sh`, montado só leitura em `/entrypoint-scripts`,
  roda a cada partida do manager, antes dos daemons, e põe na API o par do manager que o `init-certs.sh` emitiu (CA
  própria, `serverAuth`, nome `wazuh.manager`), no lugar do autoassinado que ela geraria; um par que não confere (outra
  CA, outro nome, chave de outro certificado) não entra. Quem chama a API confere com a CA: o worker pelo volume
  público, o host e os scripts pelo loopback do manager com o nome (`--resolve wazuh.manager:55000:127.0.0.1`). Os usuários de demonstração do indexer (`kibanaro`, `logstash`, `readall`,
  `snapshotrestore`) não existem, e o outro usuário padrão da API (`wazuh`) recebe uma senha aleatória descartada.
- **O manager não tem a senha do admin.** O filebeat grava os alertas com o usuário `wazuh_filebeat`, que só faz o que
  o filebeat faz (`config/indexer/roles-verax.yml`): gravar pelo `_bulk` em `wazuh-alerts-*`, criar o índice do dia,
  instalar o template e o pipeline dele. Sem leitura, sem apagar índice ou documento, sem o índice de segurança: um
  manager comprometido (ele processa log de fora como root) não apaga nem lê o que já indexou. A conexão do próprio
  manager com o indexer (bloco `<indexer>` do `ossec.conf`) fica desligada; o harvester de inventário da 4.14.9 a
  ignora, sobe e tenta criar os templates `wazuh-states-inventory-*` com a credencial do filebeat, falha (um aviso por
  índice a cada partida, no `ossec.log`) e não indexa nada, porque o inventário e o FIM estão desligados; o
  `ci-test.sh` confere que a tentativa falha. A senha do `admin` só é usada pelo smoke test; o `securityadmin` e os
  scripts de retenção e restauração usam o certificado admin, que só o contêiner do indexer tem.
- **Sem dashboard** (fase 2, PR-W1): sem o contêiner, sem o par de certificados e sem o usuário de serviço dele
  (`kibanaserver`). A operação lê os alertas pelo próprio produto ou pela API do indexer, de dentro da VM (seção
  "Ler os alertas sem o dashboard").
- **Certificados próprios.** O gerador oficial baixa e executa um script da internet sem conferir checksum; aqui
  quem emite é o `init-certs.sh`, com openssl, sem rede. A chave da CA é apagada depois da emissão e cada contêiner
  monta só o próprio par de chaves.
- **TLS sempre ligado:** HTTPS no indexer (só TLS 1.2 com cifras ECDHE-GCM) e entre os componentes, com verificação
  completa do certificado (filebeat).
- **Nada exposto.** O manager não publica nenhuma porta; sem agentes, o registro (authd) fica desligado e o remoted
  escuta só no loopback do contêiner (sem o bloco `<remote>`, o Wazuh 4.14 não sobe nenhum daemon). Os agentes nas
  instâncias do cliente são a única exceção, desligada por padrão (seção "Agentes nas instâncias do cliente"). No nó, o indexer
  também não publica porta; no EC2, só em `127.0.0.1` do host, até um security group da API ser autorizado.
- **Mapeamento de papéis mínimo.** Os mapeamentos de demonstração do indexer ficam de fora, inclusive o
  `own_index` para todos os usuários, que daria a qualquer usuário escrita num índice com o nome dele. A
  configuração de segurança é gerada inteira a cada subida (padrões da imagem + o bundle) e aplicada inteira.
- **Menos ruído e menos índice:** sem SCA, inventário e detecção de vulnerabilidades do próprio contêiner; só alertas
  de nível 5 para cima vão para o indexer, 1 shard por dia, guardados 30 dias.
- **Contêineres sem ganho de privilégio** (`no-new-privileges`). No nó, também sem capabilities (o manager recebe só
  as que o init da imagem usa), com limites de memória, CPU e processos e log com rotação.

## Nó de cliente (perfil `standard`)

Dois serviços do systemd: o `verax-node` (`start.sh up`: a guarda do metadata, os arquivos de ambiente e a pilha da
aplicação: banco, API, worker e túnel) e, depois dele, o `verax-wazuh` (`start.sh wazuh-up`), nesta ordem:
`certs-init`, `security-init`, o indexer (espera o healthcheck), o `security-admin.sh`, o `configure-indexer.sh`, o
`infra/node/bin/wazuh-apply.sh` (o `ossec.conf` do nó, com as fontes da AWS do banco), o manager sempre num contêiner
novo (`--force-recreate --no-deps`; espera o healthcheck), o `wazuh-apply.sh` de novo (a conferência do que o manager
lê; seção "Contas AWS dos clientes"), o `smoke-test.sh` e a conferência de que manager e indexer não alcançam o servidor
de metadados da VM (sem isso, os dois param e o serviço falha). Serviços separados de propósito: uma falha do Wazuh fica no `verax-wazuh`, e o banco, a API,
o worker, o túnel e o backup diário seguem no ar. `sudo systemctl restart verax-node` reinicia os dois e sobe o
`verax-wazuh` de novo mesmo quando ele tinha falhado (drop-in `verax-node.service.d/wazuh.conf`, com `Wants=`, que o
`install.sh` põe só no `standard`); `sudo systemctl restart verax-wazuh` reaplica só o Wazuh. A guarda do servidor de
metadados (`verax-metadata-guard`, antes do Docker e exigida por ele) não aceita `stop` nem `restart`: reaplique-a pelo
`restart` do `verax-node`.

- **Redes:** `wazuh` (interna, sem rota para fora) com o indexer, o manager e o worker (só para a API do manager, com
  o `verax_stats`; o worker não abre porta); `wazuh-read` (interna) com o indexer, a API e o worker; `wazuh-egress` só
  com o manager, para a saída ao S3 e ao STS. O manager não está na rede do banco nem divide rede com a API (numa rede
  só, ele chegaria à API por dentro, fora do Cloudflare, e forjaria o `X-Forwarded-For` em que ela confia). O
  `ci-test.sh` confere que o manager não alcança a `wazuh-read` e que da `wazuh-read` o manager não existe.
- **Senhas:** em `/var/lib/verax/secrets` (`wazuh-indexer-admin`, `wazuh-indexer-filebeat`, `wazuh-api`,
  `wazuh-indexer-read` e `wazuh-api-stats`, 0600), geradas pelo `install.sh` no formato de `scripts/lib-passwords.sh` e conferidas pelo
  `start.sh` antes de escrever qualquer arquivo de ambiente (formato e senhas diferentes entre si; faltando alguma,
  o erro aponta para o `install.sh`). Cada contêiner recebe só as dele, por arquivos em `/run/verax` (memória, só
  root): o manager, a do `wazuh_filebeat` e a da API dele; o `security-init` (job, sem rede), as que transforma em
  hash. A do `admin` não fica em nenhum contêiner que fica no ar.
- **API e worker:** leem o indexer com `verax_api_read` (`INDEXER_AUTH=node` no `api.env` e no `worker.env`), pelo nome
  `wazuh.indexer`, com a CA do volume `certs-public`, montado só leitura em `/etc/verax/wazuh`.
- **Medidor (PR-V6):** o worker lê os contadores do analysisd na API do manager (`WAZUH_API_URL`,
  `WAZUH_API_CA_FILE` e `WAZUH_STATS_PASSWORD` no `worker.env`; tarefa `wazuh-usage`, a cada 5 min) com o
  `verax_stats`, que o `scripts/init-api-users.sh` cria e acerta pela API, com o `wazuh-wui`, no fim do `wazuh-up`
  (idempotente: a política `verax_stats_manager_read` só com `manager:read`, o papel `verax_stats` só com ela, o
  usuário só com o papel e sem `run_as`; a senha só é trocada quando a atual não entra). Num nó em ordem, o
  `journalctl -u verax-wazuh` da última partida diz `init-api-users: verax_stats só com manager:read (nada mudou)`, e o
  smoke test confere o `verax_stats` (lê os contadores, é recusado fora do `manager:read`); para acertar de novo,
  `sudo systemctl restart verax-wazuh` (as senhas nunca vão para a linha de comando).
- **Partida e parada:** o indexer e o manager têm `restart: unless-stopped` e 60 s para parar (`stop_grace_period`:
  o filebeat grava o registro do que já enviou e o indexer fecha o translog). As imagens, fixadas pelo digest, só são
  baixadas quando faltam: a lista vem de `compose config --images` com o perfil `setup` (o que exige todos os arquivos
  de ambiente, o `bootstrap.env` vazio incluído), `docker image inspect` decide antes do `pull`, e um erro na lista para
  a partida com o motivo no journal. A partida não depende do Docker Hub.
- **AWS sem chave:** o diretório `/run/verax/wazuh-aws` (memória do host, só root), só leitura no manager em
  `/root/.aws`. Quem escreve nele é só o gerador (`manager-config`, sem rede: os profiles) e o host (o token do Google,
  `infra/node/bin/aws-token.sh`). Seção "Contas AWS dos clientes", abaixo.
- **Memória e CPU:** indexer com 3 GiB, heap de 1,5 GiB travado e 1,5 CPU; manager com 1,5 GiB e 1 CPU. Com a
  aplicação, a soma dos limites fica em cerca de 6 GiB, numa VM de 8 GB (o CI confere).
- **Alertas antigos:** o `verax-wazuh-alerts.timer` apaga todo dia os `logs/alerts/**/*.gz` do manager com mais de
  7 dias (o Wazuh os guarda sem prazo).

### Agentes nas instâncias do cliente (opcional)

Com `WAZUH_AGENTS=true` no `node.conf` (só no `standard`; desenho em `docs/ARQUITETURA.md`, roteiro em
`docs/runbooks/onboarding-cliente.md`, seção 6), o `infra/node/compose.wazuh-agents.yaml` entra no projeto: o manager
publica a 1514/tcp e a 1515/tcp, e o gerador recebe `config/manager/agents/` e a senha de registro. O
`render-manager-config.py` troca no `ossec.conf` os blocos `<remote>`, `<auth>`, `<active-response>` e
`<vulnerability-detection>` pelos de `agents/ossec-agents.conf` (registro só com senha e com o certificado do nó,
resposta ativa desligada) e escreve o `etc/authd.pass` e o `etc/shared/default/agent.conf`. O
`scripts/test-agents.sh` confere tudo num manager avulso, sem rede: o certificado do registro, a configuração aceita
por cada daemon e pelo `verify-agent-conf`, o registro pela 1515 (sem senha, com a senha errada e num grupo que não
existe, recusado; com a senha certa, registrado) e a lista dos agentes pelo `infra/node/bin/wazuh-agents-export.sh`.

### Ler os alertas sem o dashboard

Na VM, como root, com o certificado admin do próprio indexer (nenhuma senha passa pelo terminal):

```sh
cd /opt/verax/wazuh && export COMPOSE_FILE=/opt/verax/compose.yaml:/opt/verax/compose.wazuh.yaml \
  COMPOSE_ENV_FILES=/etc/verax/images.env,/run/verax/memory.env
source scripts/lib-indexer.sh
indexer_admin GET '/wazuh-alerts-*/_search?size=5&sort=timestamp:desc' </dev/null && echo "$response_body"
```

As mesmas variáveis servem para `docker compose ps`, `logs` e `exec` do nó.

## Reaplicar a configuração (EC2)

Depois de mudar algo neste diretório e rodar `terraform apply` (que atualiza o bundle no S3):

```sh
aws ssm send-command --document-name <wazuh_apply_document> \
  --targets Key=InstanceIds,Values=<wazuh_instance_id>
```

O documento baixa o bundle, confere os checksums e roda o deploy, que termina com o smoke test. O resultado
fica no histórico do Run Command.

## Trocar as senhas

- **Nó:** troque o arquivo da senha em `/var/lib/verax/secrets` (no formato de `scripts/lib-passwords.sh`, ou apague-o
  e rode o `install.sh` de novo, que gera outro) e reinicie o nó (`sudo systemctl restart verax-node`, que reinicia o
  `verax-wazuh` junto). A partida aplica as senhas novas no indexer, recria o manager, a API e o worker e confere que
  as antigas deixaram de funcionar. O Wazuh fica fora do ar por 2 a 3 minutos.
- **EC2:** aumente `password_version` no módulo `wazuh` e rode `terraform apply`. A AWS gera as senhas novas (inclusive
  a do `wazuh_filebeat`, que não existia antes do PR-W1), gravadas direto no Secrets Manager, sem passar pelo state.
  Depois, rode o documento de reaplicação (seção anterior) e faça a API reler o segredo `<nome>/wazuh-api-read`.

## Acesso da API (usuário só leitura)

A API do Verax Control lê os alertas com o usuário `verax_api_read` (T4.8). No nó, o acesso é o da seção "Nó de
cliente"; no EC2:

- **Permissão:** `read` só em `wazuh-alerts-*`. Sem escrita, sem outros índices (estado de vulnerabilidades,
  segurança) e sem permissão de cluster. O smoke test confere cada uma dessas recusas em todo deploy.
- **Senha:** no segredo `<nome>/wazuh-api-read` (`username` e `password`), separado das senhas de administração.
  O papel da API recebe leitura só desse segredo.
- **Rede:** o indexer atende em `wazuh-indexer.<zona privada>:9200` (saída `indexer_endpoint` do Terraform). A
  porta só é publicada fora de `127.0.0.1` quando há security group autorizado em `indexer_client_security_groups`,
  e a regra de entrada aceita só esses grupos.
- **TLS:** o certificado do indexer é emitido para esse nome, e o certificado público da CA é publicado no parâmetro
  `indexer_ca_parameter` a cada deploy. A API valida a cadeia e o nome; não existe opção de pular a validação.

## Contas AWS dos clientes (CloudTrail, Flow Logs, GuardDuty, WAF e CloudWatch Logs)

No nó de cliente (fase 2, PR-V4'), o manager lê os buckets e os grupos de logs autorizados de cada conta com o papel
de leitura sem chave (`verax-control-reader`, `infra/cloudformation`), com o token que o Google assina para a conta de
serviço do nó. O desenho inteiro está em `docs/ARQUITETURA.md` ("Por que papel sem chave", passo "Coletar", e
"Onboarding AWS self-service", "Coleta pelo Wazuh"); aqui, o que é deste bundle.

A lista das contas vem do banco do nó: o CLI `wazuh-sources` da API imprime as contas AWS ativas que já passaram pela
verificação, cada uma com a conta, a primeira região e as fontes autorizadas que o Wazuh lê. Nada nela é segredo. O
formato é o 2, um objeto com a versão (`{"version": 2, "accounts": [...]}`; o gerador recusa uma versão que não
conhece): em `s3`, os buckets do cadastro anterior (`"legacy": true`) e as fontes descobertas no onboarding
self-service (a trilha, os flow logs, o export do GuardDuty e o WAF por Web ACL), cada uma com a data de início dela
(`onlyLogsAfter`, no formato `2026-NOV-01`); em `logGroups`, os grupos do CloudWatch Logs por região. Um exemplo com
todo elemento, com contas fictícias, está em `tests/fixtures/aws-sources.sample.v2.json`. A lista simples de antes
(`tests/fixtures/aws-sources.example.json`) continua aceita e dá a mesma configuração. O
`infra/node/bin/wazuh-apply.sh` passa a lista ao gerador pela entrada padrão, com o IP de saída do nó em
`VERAX_NODE_EGRESS_IPS`, e o `scripts/render-manager-config.py` valida a lista inteira (qualquer valor fora do formato
para tudo, sem escrever nada) e gera:

- o `ossec.conf` do manager, com o módulo `aws-s3`: um bucket por fonte de cada conta, cada um só lido
  (`remove_from_bucket` em `no`), o WAF sem as requisições liberadas, e um bucket do GuardDuty ou do WAF do cadastro
  anterior listado por mais de uma conta lido uma vez só (pelo papel da conta de menor ID, desde a data mais antiga).
  As fontes descobertas saem com a pasta exata (`aws_account_id`, `regions` e, na trilha de organização,
  `aws_organization_id`; no WAF, o `path` da Web ACL), os flow logs sem o tráfego aceito (`discard_regex` em `ACCEPT`,
  salvo `"traffic": "all"`), e os grupos de logs num serviço `cloudwatchlogs` por conta, região e data de início, com
  `remove_log_streams` em `no`. Os buckets do cadastro anterior saem byte a byte como antes
  (`tests/fixtures/golden/`);
- as regras locais: as correlações por conta, as regras críticas e as dos flow logs como estão no bundle, e
  `verax_reader_rules.xml`, do
  modelo `config/manager/rules/verax_reader_rules.xml.tmpl` com o IP do nó (leitura do próprio nó, nível 0; a sessão
  de outro IP, nível 12; alteração do papel, nível 5);
- o `/root/.aws/config`, com um profile por conta que entra em `arn:aws:iam::<conta>:role/verax/verax-control-reader`
  (`AssumeRoleWithWebIdentity`) com o token de `/root/.aws/google-id-token`, que o host renova a cada 10 min
  (`infra/node/bin/aws-token.sh`). O ARN do papel é derivado do ID da conta, para a lista não conseguir apontar para
  outro papel. Só as chaves de uma lista fixa, nunca `credential_process`, e não há arquivo `credentials`;
- fora da GCP (a VM própria do cliente e o nó na AWS, com `VERAX_AWS_STATIC_KEYS=1`), o mesmo `/root/.aws/config` sem
  o papel nem o token: cada profile pede a sessão ao ajudante do nó, com o `credential_process` igual a
  `/var/ossec/framework/python/bin/python3 -I /verax/aws-session.py verax-<conta>`. É a única exceção à regra "nunca
  `credential_process`", que existe para dado do cliente nunca virar execução de processo e continua valendo: o valor é
  montado só de constantes do gerador e do nome do profile (12 dígitos), comparado inteiro, e qualquer outro é recusado.
  O ajudante (`scripts/aws-session.py`, montado só leitura no manager pelo `infra/node/compose.wazuh.yaml`) recebe só o
  nome do profile, lê o arquivo `/root/.aws/sessions`, que o host renova a cada 10 min (`infra/node/bin/aws-token.sh`:
  uma sessão de 1 hora por conta, com a validade), e devolve ao botocore a sessão daquela conta com a validade. Com ela,
  o botocore volta a pedir quando faltam menos de 15 min, e uma leitura que passa de 1 hora segue com a sessão
  seguinte. Com a sessão pronta num arquivo `credentials` (até 04/12/2026), o botocore a lia uma vez só: a execução
  longa morria com ela vencida, sem marcador, e recomeçava do mesmo ponto. O gerador apaga o `credentials` que sobrou.

O gerador imprime só o hash da configuração que o manager lê ao subir: o `wazuh-apply.sh` troca a configuração do
manager só quando ele muda e, se o manager não ficar saudável em 180 s, devolve a configuração anterior com os profiles
dela (guardados juntos em `<config>/.prev`, que o init da imagem não copia; o token do Google fica como o host o deixou)
com `VERAX_MANAGER_CONFIG_ROLLBACK=1`. O `scripts/test-aws-profile.sh` (no CI) confere na imagem, sem rede, que o boto3
do manager entra no papel por esses profiles e, fora da GCP, que ele assina com a sessão que o ajudante devolve, pede
de novo perto do vencimento e passa a assinar com a sessão nova depois de o host trocar o arquivo.

**Como a configuração chega ao manager.** Quem copia o volume da configuração gerada (`/wazuh-config-mount`) para
`/var/ossec/etc` é o init da imagem (`/etc/cont-init.d/0-wazuh-init`, função `mount_files`), e ele só chega à cópia
quando roda inteiro. No reinício do mesmo contêiner, num nó sem grupos de agentes, ele para antes: o
`mount_permanent_data` vê o volume `var/multigroups` vazio e tenta copiar o conteúdo dele de `data_tmp`, que a
primeira partida apagou, e o script sai com 1 (`0-wazuh-init: exited 1`, Wazuh 4.14.9; o init da 4.14.11 é o
mesmo). Até 04/12/2026, o `wazuh-apply.sh` reiniciava o mesmo contêiner: o manager subia saudável com a configuração
da primeira partida, e o sinal dizia ok. Agora:

- **a troca é sempre um contêiner novo** só do manager (`docker compose up --force-recreate --no-deps wazuh.manager`),
  no `wazuh-apply.sh` e no `start.sh wazuh-up`: o init roda do começo, com o `data_tmp` da imagem, como na instalação
  e numa atualização. O indexer fica como está. O `wazuh-up` para o manager antes da primeira chamada do
  `wazuh-apply.sh` (que só deixa a configuração pronta, sem partida nem sinal): mesmo com ele religado pelo Docker
  depois de uma queda do nó, a única partida é a do `wazuh-up`, conferida pela segunda chamada;
- **a conferência** (job `manager-config-check`: o gerador com `--effective`, os volumes `manager-config` e
  `manager-etc` só leitura, sem rede e sem nenhuma capability; o root do job tem o grupo `wazuh` e lê a pasta do
  manager por ele) imprime o hash dos arquivos que o manager tem em `/var/ossec/etc`, nos caminhos da configuração
  gerada e com a mesma conta do hash dela (o `authd.pass` fica de fora, nem é lido; um link não é seguido; o que o
  manager tem a mais não conta). A capability de ler tudo (`DAC_READ_SEARCH`) ficou de fora de propósito: no seccomp
  padrão do Docker, ela também libera o `open_by_handle_at` (o escape conhecido como "Shocker"). O sinal só diz `ok`
  com o hash igual ao do gerador e o manager saudável; com o manager parado não há o que conferir, e o sinal fica como
  estava até ele subir (o `wazuh-up` chama o `wazuh-apply.sh` de novo depois da partida). A conferência roda depois de
  cada troca e a cada execução com a configuração que o manager deveria rodar, sem reiniciar nada: um manager que subiu
  de novo por fora (um `docker start`, uma partida antiga) com o volume de antes é visto, e a configuração é aplicada
  de novo (contada como duas trocas); um que lê a gerada mas não está saudável (o contêiner do `wazuh-up` que não
  passou do healthcheck) dá `error`, sem reiniciar;
- **a recuperação**, quando o contêiner novo sobe saudável sem a configuração gerada: a mesma cópia do init, de dentro
  do manager (`cp -r /wazuh-config-mount/etc /var/ossec/`, que mantém o dono e o modo dos arquivos que já existem), e o
  reinício do mesmo contêiner, que não depende do init (os arquivos já estão no lugar). Ainda diferente, o sinal
  `error`, e a configuração fica em `/run/verax/wazuh-apply/unapplied`: enquanto a lista for a mesma, as execuções
  seguintes só conferem, sem reiniciar em laço. Para tentar de novo: `sudo systemctl restart verax-wazuh`. A conferência
  que não roda nunca vira `ok` nem reinício.

O `journalctl -u verax-wazuh-apply` diz, pelo nome, quais arquivos o manager tem diferentes da configuração gerada. O
`tests/wazuh-apply-test.sh` do nó simula o init da imagem (a cópia só num contêiner novo) e o `scripts/ci-test.sh`
reproduz o defeito com a imagem: o reinício do mesmo contêiner fica registrado, e o contêiner novo e a recuperação têm de
fazer o manager ler a configuração gerada. O init ainda troca dois marcadores no `ossec.conf` depois da cópia
(`to_be_replaced_by_hostname` e `to_be_replaced_by_cluster_key`): a configuração gerada não pode ter nenhum dos dois,
ou a conferência nunca daria igual (`tests/test_render_manager_config.py` confere).

No fim de cada execução, o `wazuh-apply.sh` grava para o worker o sinal `applied` (`/run/verax/wazuh-signal/applied`,
sem segredo): a geração da lista (o SHA-256 dela), `ok` ou `error`, a hora e `seq`, o número de sequência das trocas
da configuração que o manager roda. O contador fica no disco do nó (`/var/lib/verax/wazuh-apply/seq`) e aumenta antes
de cada troca da configuração do manager (o contêiner novo com a nova, o da volta à anterior, o reinício da
recuperação, e a troca que a conferência acha feita por fora); o worker usa o salto do número para saber que perdeu uma
troca (`docs/ARQUITETURA.md`, "Dono dos alertas do CloudWatch Logs").

O `scripts/test-aws-sources.sh` confere, também na imagem e sem rede, o que as fontes do onboarding self-service
combinam com o módulo: o leitor de configuração do Wazuh (`wazuh-modulesd -t`) aceita o `ossec.conf` gerado para a
lista de exemplo (e recusa uma etiqueta desconhecida), cada entrada passa pelos validadores do próprio módulo, as
regiões do gerador são as do módulo, e os marcadores que o código do módulo grava são lidos de volta pelo exportador.

**Marcadores da leitura.** O `scripts/export-aws-progress.py` roda dentro do contêiner do manager (o host o chama a
cada 5 min, `infra/node/bin/wazuh-progress.sh`) e só lê: abre para leitura os bancos SQLite em que o módulo guarda o que
já leu (`/var/ossec/wodles/aws/s3_cloudtrail.db` e `aws_services.db`) e imprime, numa linha de JSON, o último objeto
lido de cada bucket, conta e região e o último evento de cada grupo de logs. O worker usa esse sinal para mostrar no
painel o estado de cada fonte. Nenhum conteúdo de log sai dali.

O mesmo exportador lê o fim do registro do manager (`/var/ossec/logs/ossec.log`, só leitura, os últimos 8 MB) e
monta a parte `runs`: por bucket, caminho, tipo e conta, em quantas passagens seguidas do módulo (de
`Starting fetching of logs.` a `Fetching logs finished.`) alguma execução terminou com erro (a linha
`Executing Bucket Analysis` seguida de `Returned exit code`), desde quando, o código da última e quando foi a última
passagem em que todas deram certo. A conta é por passagem porque o mesmo bucket pode ter dois blocos na lista (fontes
autorizadas em dias diferentes), que a linha do módulo não distingue: o bloco que dá certo não zera a conta do que
falha. O módulo só grava os marcadores no fim de uma execução: a que termina com erro relê o mesmo trecho na seguinte.
Com 3 seguidas e o marcador da fonte parado desde a primeira, o worker marca a fonte como parada com o motivo
`run_failing` e avisa no log dele. Só as linhas do módulo no formato exato do `wm_aws.c` 4.14.9 contam, e de cada uma
saem só o nome do bucket, o caminho, o tipo, a conta, o código e a hora, conferidos: nenhuma mensagem.

**EC2 legado.** O fluxo antigo do EC2 (o papel `VeraxControlReadOnly` com `ExternalId`, pela credencial da instância)
não existe mais: o gerador recusa a lista com `externalId`, e o deploy do EC2 só sobe sem contas AWS
(`WAZUH_AWS_SOURCES_FILE` ausente ou com `[]`).

**Correlações por conta.** Um Wazuh atende todos os clientes, e as regras de frequência da AWS no Wazuh contam
eventos de qualquer conta: três logins com falha num cliente e três noutro disparavam "Possible break in attempt"
(80255) no segundo. O `config/manager/rules/verax_aws_rules.xml` sobrescreve essas regras (80252, 80255 e 80443)
para contarem só eventos da mesma conta (no WAF, da mesma Web ACL). O gerador instala o arquivo junto com o
`ossec.conf`. O `scripts/test-rules.sh` confere o efeito no `wazuh-logtest` (também o das regras do papel de leitura
e o das regras críticas) e falha se uma versão nova do Wazuh trouxer outra correlação da AWS que ainda não foi
avaliada, ou outra regra na cadeia do CloudTrail de que as regras do papel e as críticas não sejam filhas.

**Regras críticas da AWS (fase 2, PR-V7).** O `config/manager/rules/verax_aws_critical_rules.xml` (100300 a 100324)
traz o subconjunto crítico do catálogo da AWS no CloudTrail do cliente, mais o WAF desligado ou alterado:

| Regras          | Nível   | O que detecta                                                                                       | MITRE        |
| --------------- | ------- | --------------------------------------------------------------------------------------------------- | ------------ |
| 100300 e 100301 | 10 e 12 | Login no console com a conta root, com e sem MFA                                                    | T1078.004    |
| 100302          | 8       | Login no console de um usuário IAM sem MFA (o SSO fica de fora)                                     | T1078.004    |
| 100303 e 100304 | 12 e 10 | Chave de acesso criada pela root para ela mesma e para um usuário IAM                               | T1098.001    |
| 100305 a 100307 | 12      | Permissão de administrador: `AdministratorAccess`/`IAMFullAccess` ou `Action` e `Resource` `"*"`    | T1098.003    |
| 100308 e 100309 | 12      | Papel que qualquer conta assume (confiança para `"*"` sem `Condition`)                              | T1098.003    |
| 100310          | 12      | CloudTrail parado ou apagado                                                                        | T1562.008    |
| 100311 a 100313 | 12      | GuardDuty desligado ou silenciado (detector, administradora, IPs confiáveis, exportação, arquivar)  | T1562.001    |
| 100314          | 12      | Bucket S3 aberto ao público (política sem `Condition`, ACL para AllUsers ou AuthenticatedUsers)     | T1530, T1537 |
| 100315 a 100318 | 10 e 12 | Grupo de segurança aberto para a internet; 12 com todo o tráfego ou porta de administração ou banco | T1562.007    |
| 100319          | 12      | Snapshot do EBS ou do RDS, ou AMI, compartilhado publicamente                                       | T1537        |
| 100320          | 12      | Domínio transferido, destravado ou com DNS trocado                                                  | T1584.001    |
| 100321          | 12      | Conta saiu da organização ou política da organização removida                                       | T1484        |
| 100322 e 100323 | 10 e 7  | WAF desligado, desassociado ou sem log; regras do WAF alteradas                                     | T1562.008/7  |
| 100324          | 10      | A conta root usada para alterar a conta (a mais genérica; a específica vale no empate)              | T1078.004    |

Só contam o que aconteceu: o evento com `errorCode` fica com as regras do Wazuh. Cada regra é filha da mesma cadeia
do CloudTrail que as do papel de leitura (ou de outra regra crítica que ela refina), e entre irmãs o Wazuh tenta a de
nível mais alto primeiro: a alteração crítica vale sobre a do papel e sobre a da root. O papel de leitura do nó só lê,
e nenhuma regra crítica casa leitura. O título em português de cada regra, fixo, está no dicionário da API
(`apps/api/src/alerts/aws-rule-titles.ts`), e a descrição de cada regra começa por ele; os padrões que olham a
política, o grupo de segurança e o snapshot estão explicados no comentário do arquivo. O XML do Wazuh recusa o
conteúdo de um elemento com 2.048 caracteres ou mais, e o `test-rules.sh` confere o tamanho.

### Regras de Flow Logs

O `config/manager/rules/verax_aws_flow_rules.xml` (100400 a 100499) traz as duas correlações dos flow logs da VPC
(onboarding self-service da AWS). O Wazuh só classifica cada registro (80401 no aceito, nível 3; 80402 no rejeitado,
nível 4), abaixo do corte dos alertas do nó (`log_alert_level` 5): sem estas duas, o tráfego rejeitado é lido e medido,
e nada vira alerta. As regras do Wazuh ficam como estão. **Os limites:**

| Regra  | Nível     | O que conta                                                                                                 | Limite      | Ignore | MITRE |
| ------ | --------- | ----------------------------------------------------------------------------------------------------------- | ----------- | ------ | ----- |
| 100400 | 8 (média) | Varredura: registros rejeitados da mesma conta e do mesmo endereço de origem, para qualquer destino e porta | 40 em 120 s | 60 s   | T1046 |
| 100401 | 10 (alta) | Insistência em porta de administração remota: os mesmos, para o mesmo destino e a mesma porta, 22 ou 3389   | 15 em 120 s | 60 s   | T1110 |

- **Cada registro é um fluxo**, e não um pacote: a AWS soma numa linha os pacotes do mesmo fluxo (origem, destino,
  portas e protocolo) numa interface e numa janela de captura. 15 registros para a porta 22 são 15 conexões diferentes.
- **Os 120 s contam a chegada ao analysisd**, e não o horário do tráfego: o módulo lê os objetos novos do bucket a cada
  5 min e entrega os registros de cada objeto de uma vez. Na prática, o limite vale para o que uma leitura traz (uns 5 a
  10 min de tráfego).
- **Só o tráfego rejeitado conta** (a mãe das duas é a 80402): o aceito casa com a 80401 e, no nó, nem chega ao
  analysisd.
- **Cada regra só soma registros da mesma conta** (`aws.aws_account_id`), como as correlações por conta.
- **A passada pela porta 22 de várias máquinas não é insistência** (o destino tem de ser o mesmo): conta para a
  varredura. As portas 22 e 3389 não somam entre si, e os registros de uma insistência não somam para a varredura (o
  Wazuh não conta de novo o registro que já entrou num alerta de nível igual ou maior).
- **O ignore é da regra, e não do endereço** (é assim no Wazuh): nos 60 s depois de um alerta, uma segunda origem que
  passe do limite também fica sem alerta dessa regra. Como uma leitura do bucket chega em segundos, o efeito é no máximo
  um alerta de cada regra por leitura (a cada 5 min); a origem que continua volta a contar na leitura seguinte. É o
  preço de uma rajada virar um alerta só. Sem o ignore, a mesma rajada daria um alerta a cada 40 (ou 15) registros, e o
  achado continuaria um só.

**Para ajustar um limite:** mude o número no arquivo das regras e, junto, na guarda dos limites do
`scripts/test-rules.sh`, nesta tabela e na de `docs/ARQUITETURA.md` ("Regras de Flow Logs"). O `test-rules.sh` confere
no `wazuh-logtest` da imagem: abaixo do limite, nada; no limite, um alerta, com o nível, o MITRE, a conta e o endereço;
a rajada que continua dentro do ignore, nenhum outro; o tráfego aceito, dois endereços e duas contas não somam. A regra
nova entra no nó na atualização seguinte (o hash da configuração muda, e o manager reinicia uma vez).

Na API, o alerta de cada uma vira um achado por regra, conta e endereço de origem, com o título fixo do dicionário
(`apps/api/src/alerts/aws-rule-titles.ts`); a rajada do mesmo endereço em outra hora só vira outro achado se o primeiro
já foi triado (`apps/api/src/alerts/wazuh-alert.ts`, `VPC_FLOW_CORRELATION_RULES`).

### Regras dos logs das aplicações e da injeção barrada pelo WAF

O `config/manager/rules/verax_app_rules.xml` (100500 a 100509) lê as linhas que o serviço `cloudwatchlogs` do módulo
entrega (o `location` `Wazuh-AWS`, sem `integration`): erro de sintaxe SQL e coluna desconhecida (nível 12, T1190, com
ignore de 60 s), rejeição de promessa não tratada do Node.js (100502, nível 3, abaixo do corte) e a rajada de 5 em 10 min
(100503, nível 10, ignore de 10 min), e o Redis sem memória (100504, nível 10, ignore de 10 min). Casam só com códigos e
frases fixas, nunca com palavras soltas, e só com o `location` do módulo.

O `config/manager/rules/verax_aws_waf_rules.xml` (100510 a 100519) sobe o bloqueio do WAF (80442) quando a regra que barrou
é de injeção de SQL ou de XSS: de um grupo da AWS (100510, pelo `terminatingRule` de `ruleGroupList`) ou do cliente (100511,
pelo `conditionType` de `terminatingRuleMatchDetails`), nível 8; 5 em 10 min da mesma Web ACL e do mesmo IP são a 100512,
nível 12. O bloqueio de injeção não soma para a rajada genérica (80443). O `scripts/test-rules.sh` confere cada regra e o
que não deve casar; o que é de um cliente (a rota, o limite, os endereços de um incidente) não entra aqui: vai nas regras
por cliente do worker (`docs/runbooks/regras-por-cliente.md`).

## Retenção e backup

- **Retenção (decisão D-6 da fase 2):** a política ISM `verax-retencao` apaga os índices diários do Wazuh
  (`wazuh-alerts-*`, `wazuh-monitoring-*` e `wazuh-statistics-*`) com 30 dias (`ALERT_RETENTION_DAYS`; o Terraform do
  EC2 passa o dele). Ela vale para os índices novos, pelo `ism_template`, e é ligada aos que já existiam. Os achados
  ficam no Postgres pelo prazo do plano; só o evento bruto do detalhe do achado expira com o índice.
- **1 shard por dia:** o template legado `verax-alertas` (order 1) vale por cima do template do Wazuh (3 shards) nos
  índices `wazuh-alerts-4.x-*`: 1 shard e nenhuma réplica. Com 30 índices, ficam 30 shards.
- **Snapshot diário:** a política de Snapshot Management `verax-diario` faz o snapshot dos índices `wazuh-*` às
  02:00 de Brasília no repositório em disco `verax-snapshots` e mantém 7 dias (mínimo de 3 snapshots). No nó, ele
  fica só no disco (contra erro lógico; o disco inteiro tem o snapshot diário da GCP), sem cópia para o bucket.
- **Cópia no S3 (EC2):** às 03:00 de Brasília o timer `verax-snapshot-sync` espelha o repositório no bucket de backup
  (saída `backup_bucket`), privado, cifrado com KMS e versionado. A imagem oficial do indexer não traz o plugin
  `repository-s3`, por isso a cópia é feita pelo host.

Tudo isso é aplicado a cada subida por `scripts/configure-indexer.sh`, de forma idempotente, usando o certificado
admin do indexer (sem senha).

### Restaurar o backup

Roteiro testado em todo `ci-test.sh` (snapshot, índice apagado, restauração com e sem renomear, mesma contagem).
Como root, em `/opt/verax/wazuh` no nó (com as variáveis `COMPOSE_*` da seção "Ler os alertas sem o dashboard") ou
em `/opt/verax-wazuh` no EC2:

1. **Escolha o que restaurar.** Para conferir o que existe:
   `source scripts/lib-indexer.sh && indexer_admin GET '/_cat/snapshots/verax-snapshots?v' </dev/null && echo "$response_body"`.
2. **Disco perdido:** no nó, restaure o snapshot do disco da GCP (traz o repositório junto). No EC2, suba o Wazuh pelo
   documento de reaplicação e traga o repositório do S3 junto com a restauração, usando `--from-s3`.
3. **Restaure:**
   - para conferir dados antigos sem mexer nos atuais (recomendado), use `--rename`. Os índices voltam como
     `restaurado-<nome>`, fora da política de retenção (índices com mais de 30 dias seriam apagados pela política se
     voltassem com o nome original):

     ```sh
     bash scripts/restore-snapshot.sh --rename latest 'wazuh-alerts-4.x-2026.11.*'
     ```

   - para recompor os índices originais (perda de dados), os de mesmo nome não podem estar abertos. O script não
     apaga nem fecha nada, para não perder dado por engano:

     ```sh
     bash scripts/restore-snapshot.sh --from-s3 latest 'wazuh-alerts-*'
     ```

4. **Confira** a contagem: `indexer_admin GET '/<índice>/_count' </dev/null`. Quando terminar a análise, apague os
   índices `restaurado-*`.

## Diagnóstico

No nó, `systemctl status verax-wazuh` e `journalctl -u verax-wazuh` (a sequência da partida e o smoke test) e, com as
variáveis `COMPOSE_*` da seção "Ler os alertas sem o dashboard", `docker compose ps`,
`docker compose logs --tail 100 wazuh.manager` e `docker stats`. No EC2, a compose exige as senhas até para `ps` e
`logs`; use o Docker direto (`sudo docker ps` e `sudo docker logs --tail 100 verax-wazuh-wazuh.manager-1`). Lá, os
mesmos logs estão no CloudWatch, no grupo `/verax-control/<nome>/wazuh`.

## Renovar os certificados

Os certificados valem 5 anos, e a CA, 10 (a data aparece no log da primeira subida). Como a chave da CA não é
guardada, renovar significa emitir uma CA nova: pare o Wazuh, apague os volumes dos certificados e suba de novo.

- **Nó:** `sudo systemctl stop verax-node` (para o `verax-wazuh` junto), depois
  `sudo docker volume rm verax_certs-indexer verax_certs-manager verax_certs-public` e
  `sudo systemctl start verax-node verax-wazuh`. A API e o worker passam a confiar na CA nova sozinhos: ela fica no
  mesmo volume.
- **EC2:** pare e remova `verax-wazuh-wazuh.manager-1` e `verax-wazuh-wazuh.indexer-1`, apague os volumes
  `verax-wazuh_certs-indexer`, `verax-wazuh_certs-manager` e `verax-wazuh_certs-public` e rode o documento de
  reaplicação. A API precisa receber a CA nova (parâmetro do SSM).

## Testar localmente

Com Docker, uns 5 GB livres e `/run/verax` gravável (em Linux: `sudo install -d -o "$USER" /run/verax`):

```sh
cd infra/wazuh && bash scripts/ci-test.sh
```

O teste sobe o Wazuh como o nó (o `compose.yaml` e o `compose.wazuh.yaml` de `infra/node`) num projeto próprio,
`verax-wazuh-ci`, apagado com os volumes no começo e no fim, e recusa rodar num nó. Ele termina com a atualização do
manager da versão anterior (`UPGRADE_FROM`, no começo do script) para a da compose, com os mesmos volumes: o código
que a imagem nova traz para os volumes persistentes (wodles, integrations, active-response/bin e agentless) não pode
ficar escondido por eles, e o marcador do módulo da AWS tem de continuar lá. Quando o Dependabot subir a versão,
`UPGRADE_FROM` passa a ser a que estava em produção.

As regras locais da AWS têm um teste próprio, mais leve (só um manager avulso): `bash scripts/test-rules.sh`. No
Windows, rode-o num contêiner Linux com o Docker do host (por exemplo, `debian:12` com o socket do Docker e o binário
do `docker:cli` montados): no Git Bash, o `docker cp` não acha as pastas temporárias do script. O `ci-test.sh` também
precisa de um shell Linux (o caminho `/run/verax` é o do host do Docker).

## Riscos conhecidos

- Manager e indexer estão no mesmo host. O manager não tem mais a senha do admin do indexer (usuário `wazuh_filebeat`,
  só escrita), mas divide o kernel e o Docker com o resto do nó.
- Os contêineres do manager e do indexer não rodam com sistema de arquivos só leitura: as imagens oficiais escrevem
  em vários caminhos internos na inicialização. Os jobs de inicialização rodam só leitura.
- No nó, 2 vCPU contra as 4 que a documentação do Docker do Wazuh pede: o ensaio da homologação mede (24 h de
  `docker stats`), com a e2-standard-4 como plano B.
- O volume dos wodles guarda o marcador do módulo da AWS e o código dos módulos. O init da imagem copia o código a cada
  partida (lista de exclusão dela); o `ci-test.sh` confere isso a cada versão nova.
