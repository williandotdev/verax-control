# Versão do nó: imagens públicas e manifesto assinado

Preparação do modo próprio (o nó na nuvem do cliente, fase 3, SH-02). Um nó fora da GCP da Verax precisa de duas
coisas que o nó da Verax não precisa: baixar as imagens **sem login em registro nenhum** e saber, **sem o `gh` e sem
acesso à Verax**, que a versão que vai instalar foi publicada pela Verax. Este roteiro cobre as duas peças e o que o
responsável faz uma vez só. Desde 06/11/2026, o nó na infraestrutura do cliente é só por contrato direto; o guia que o
cliente segue é `docs/runbooks/instalacao-no-cliente.md`.

**O nó da Verax não muda.** Ele continua com o `deploy.sh`: imagens do Artifact Registry, pelo digest conferido com
`gh attestation verify` (`docs/runbooks/no-verax.md`). Tudo aqui é acréscimo.

## Como funciona

1. **Imagens no GHCR, com o mesmo digest.** O workflow `Imagens do nó` publica a API e as migrations no Artifact
   Registry, como antes, e depois um segundo job (`ghcr`, o único com `packages: write`) copia as duas para
   `ghcr.io/williandotdev/verax-control/api` e `/migrate`, com a tag do commit:
   - a cópia é pelo digest, com `docker buildx imagetools create --prefer-index=false`, que copia o manifesto byte a
     byte (o padrão, `--prefer-index=true`, embrulharia uma imagem de plataforma única num índice novo, com outro
     digest). O job lê o digest no GHCR e para se for diferente do Artifact Registry;
   - a atestação de origem vale para o digest, onde quer que a imagem esteja. A cópia ganha mais uma atestação, com o
     nome do GHCR, guardada também no próprio registro: dá para conferir com `--bundle-from-oci`, sem a API do GitHub;
   - se o job do GHCR falhar, o Artifact Registry e o nó da Verax não são afetados.
2. **Imagens de terceiros pela origem.** Wazuh (GPLv2), PostgreSQL e cloudflared **não** são copiados pela Verax: o
   nó os baixa do registro de origem (Docker Hub), pelo digest já fixado em `infra/node/compose*.yaml`. Assim a Verax
   não redistribui imagem de terceiro. Sem login, o Docker Hub aceita 100 pulls a cada 6 horas por IP; uma instalação
   baixa 4 imagens de terceiros.
3. **Manifesto assinado por versão.** O workflow `Versão do nó` (disparo manual, environment `release` com aprovação)
   promove um commit da `main` a uma versão `node-vX.Y.Z`:
   - confere que as duas imagens do commit descem do GHCR sem login e que cada digest tem a atestação do workflow
     `Imagens do nó`, na `main`, nesse commit, num executor do GitHub (as opções do `deploy.sh`);
   - monta o pacote do nó do commit (`scripts/node-release.sh package`): `infra/node` sem os testes, mais a
     configuração e os scripts do Wazuh, igual byte a byte em qualquer máquina (dá para refazer e comparar);
   - monta, num job à parte sem identidade nem segredo (o job `painel`: o `pnpm install` roda o código das
     dependências), o bundle do painel do commit (`scripts/node-release.sh panel`): o build único do `apps/web`
     (`VITE_API_URL=https://api-{tenant}.veraxsistemas.com.br`) em `panel-<commit>.tar.gz`, um tar ustar com data, dono
     e permissões fixos; o job `assinar` confere o SHA-256 que o job `painel` disse;
   - monta o instalador da VM própria do cliente (`scripts/node-release.sh installer`): o
     `infra/node/bin/verax-install.sh` do commit com a versão, o `verify-release.sh` e as chaves de `infra/node/keys`
     do mesmo commit embutidos, igual byte a byte em qualquer máquina;
   - escreve o `manifest.json` (com o `panel` e o `installer`) e só então pede o token do GitHub, troca pelo papel de
     assinatura na AWS e assina no KMS da AWS. A assinatura só vale se fechar com as chaves do próprio pacote e com as
     da `main`;
   - cria a tag no commit e o release com `verax-node.tar.gz`, `verax-install.sh`, `panel-<commit>.tar.gz`,
     `manifest.json` e `manifest.json.sig` (o pacote, o instalador e o bundle com atestação de origem).
4. **O nó confere no host.** `infra/node/bin/verify-release.sh manifest.json manifest.json.sig` usa só o `openssl`,
   com as chaves públicas do pacote **já instalado** (`keys/release-*.pem`). Nunca com as do pacote novo: quem
   trocasse o pacote trocaria a chave junto.

### O manifesto (`schema: 1`)

| Campo              | Conteúdo                                                                                                  |
| ------------------ | --------------------------------------------------------------------------------------------------------- |
| `kind`             | Sempre `verax-node-release`                                                                               |
| `version`          | O commit (40 hexadecimais), o mesmo `--version` do `install.sh`                                           |
| `release`          | A tag, `node-vX.Y.Z`                                                                                      |
| `releasedAt`       | Hora da promoção (UTC)                                                                                    |
| `package`          | `url` do `verax-node.tar.gz` no release e o `sha256` dele                                                 |
| `images`           | `api` e `migrate`, no GHCR, pelo digest                                                                   |
| `thirdPartyImages` | As imagens de terceiros exatamente como os compose do pacote as fixam (nome, tag e digest), sem repetição |
| `notes`            | O endereço do release                                                                                     |
| `panel`            | `url` do `panel-<commit>.tar.gz` no release e o `sha256` dele: o painel que anda com o nó (a frota)       |
| `installer`        | `name` (`verax-install.sh`) e o `sha256` do instalador da VM própria do cliente, que o console mostra     |

O `installer` é opcional, como o `panel`: o `verify-release.sh` só confere a assinatura, e quem lê o manifesto (o
`boot-install.sh`, o `update.sh` e o plano de controle) ignora campos que não usa, então as versões de antes dele
continuam valendo. Só o `verax-install.sh` o exige: ele confere que é o instalador que o manifesto da versão descreve.

A assinatura é ECDSA P-256 com SHA-256 sobre os bytes exatos do arquivo, no formato DER que o KMS devolve (o da AWS
desde a saída da GCP; o Cloud KMS até a `node-v1.6.0`, com o mesmo algoritmo e o mesmo formato). Uma
versão sem `panel` (promovida antes de 16/11/2026) não vai para a frota (`panel_bundle_missing`): o painel não teria
como andar junto. Os campos `minUpgradeFrom`, `migrations` e `channel` do modo próprio continuam para o SH-06; a volta
automática do atualizador do host não depende deles (as migrations são aditivas, abaixo).

## Uma vez só (responsável)

### 1. Tornar públicos os pacotes do GHCR

O primeiro `Imagens do nó` depois do merge (um merge que mexa na API, ou Actions → Imagens do nó → Run workflow)
cria dois pacotes **privados** na sua conta: `verax-control/api` e `verax-control/migrate`. O GitHub não tem API para
mudar a visibilidade de um pacote; é pelo site, uma vez em cada um:

1. github.com → seu perfil → **Packages** → `verax-control/api`;
2. **Package settings** (à direita) → no fim, em **Danger Zone**, **Change visibility** → **Public**;
3. digite o nome do pacote e confirme (**I understand the consequences, change package visibility**);
4. repita com `verax-control/migrate`.

> **Não tem volta:** um pacote público não pode voltar a ser privado (documentação do GitHub). O código já é público,
> e a imagem não leva segredo (o CI passa o Trivy na imagem a cada PR), então a exposição a mais é quase nenhuma.

Na mesma página, em **Manage Actions access**, o repositório `verax-control` deve aparecer com acesso de escrita (o
GitHub concede sozinho ao pacote criado pelo workflow do repositório). Se o job `ghcr` falhar com `denied`, adicione o
repositório ali com **Add Repository** e rode o workflow de novo.

Conferir o pull anônimo, numa máquina sem login no GHCR:

```bash
docker logout ghcr.io
docker pull ghcr.io/williandotdev/verax-control/api:COMMIT
```

### 2. A chave de release (`infra/aws/envs/release`)

Um ambiente próprio do Terraform, na conta **Verax Plataforma** (nunca na conta dos nós), com estado próprio (chave
`release/terraform.tfstate` no bucket de estado da conta): a chave `alias/verax-release-node-manifest` (ECC_NIST_P256,
uso SIGN_VERIFY, protegida contra exclusão), o provedor OIDC do GitHub na conta e o papel `/verax/verax-release-signer`,
que só assina (`kms:Sign` nessa chave, só o digest, só em ECDSA_SHA_256). O papel só aceita o token do GitHub com o
audience do STS, o subject imutável, os IDs do dono e do repositório, o environment `release`, a `main` e o arquivo
`versao-no.yml` (as chaves de condição que o STS lê do GitHub; ele não lê `event_name` nem `runner_environment`, e a
aprovação obrigatória do environment cobre o disparo). A política da chave nega a assinatura a qualquer outro,
inclusive a quem administra a conta: para assinar por fora, seria preciso trocar a política, e a troca fica no
CloudTrail.

Com o perfil de administrador da conta Plataforma (Identity Center):

```bash
cd infra/aws/envs/release
export AWS_PROFILE=PERFIL_DA_PLATAFORMA
terraform init -backend-config="bucket=BUCKET_DE_ESTADO_DA_PLATAFORMA"
terraform plan -var account_id=ID_DA_CONTA_PLATAFORMA    # Plan: 5 to add, 0 to change, 0 to destroy.
terraform apply -var account_id=ID_DA_CONTA_PLATAFORMA
terraform output -json github_environment
terraform output -raw release_public_key_file   # infra/node/keys/release-node-manifest-aws-v1.pem
```

O `plan` só cria: o provedor OIDC, o papel, a política dele, a chave e o apelido. A chave tem `prevent_destroy` e 30 dias
de espera antes de uma exclusão. Conferir que nem o administrador assina (a resposta tem de ser `explicit deny`):

```bash
printf teste | openssl dgst -sha256 -binary > /tmp/digest.bin
aws kms sign --key-id alias/verax-release-node-manifest --message-type DIGEST --signing-algorithm ECDSA_SHA_256 \
  --message fileb:///tmp/digest.bin
```

### 3. A pública no repositório

Grave a saída `release_public_key_pem` no arquivo de `release_public_key_file`, copie a mesma pública, byte a byte, em
`apps/control-plane/src/provisioning/release-keys.ts` (o teste `release-manifest.test.ts` confere) e abra um PR:

```bash
terraform output -raw release_public_key_pem > ../../../node/keys/release-node-manifest-aws-v1.pem
openssl pkey -pubin -in ../../../node/keys/release-node-manifest-aws-v1.pem -noout -text | grep 'ASN1 OID: prime256v1'
```

É a pública: nada secreto. Só um commit da `main` que já tenha esse arquivo pode virar versão (o workflow para se a
assinatura não fechar com as chaves do pacote). A pública da chave antiga do Cloud KMS (`release-node-manifest-v1.pem`)
continua no pacote enquanto houver nó instalado com ela: um nó só aceita uma versão assinada por uma chave que ele já
tem, e os nós instalados até a `node-v1.6.0` só têm a do Cloud KMS.

### 4. O environment `release` no GitHub

Settings → Environments → **New environment** → `release`:

- **Required reviewers:** você. Desmarque **Prevent self-review**, senão ninguém aprova o próprio disparo;
- **Deployment branches and tags:** **Selected branches and tags** → `main`;
- **Environment variables:** as duas da saída `github_environment` (`RELEASE_AWS_ROLE_ARN` e `RELEASE_AWS_KEY_ARN`).
  Nenhum segredo: o workflow não guarda credencial nenhuma, troca o token do GitHub pelo papel a cada versão.

Sem as duas variáveis, o workflow para no primeiro passo e diz qual falta.

## Promover uma versão

1. Escolha o commit da `main`. O resumo do `Imagens do nó` daquele commit mostra os digests no Artifact Registry e no
   GHCR (os mesmos).
2. Actions → **Versão do nó** → **Run workflow**, na `main`: `commit` (40 hexadecimais) e `version` (`X.Y.Z`).
3. Aprove o job `assinar` quando o GitHub pedir.
4. No fim, o release `node-vX.Y.Z` tem o pacote, o manifesto e a assinatura, e as notas listam os digests e como
   conferir.

| Erro no job                                      | O que fazer                                                                                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `... não desce sem login` ou `Sem token anônimo` | O pacote ainda é privado (passo 1) ou o `Imagens do nó` não publicou esse commit no GHCR (rode o workflow, que publica o commit da `main`). |
| `sem atestação válida do workflow Imagens do nó` | A imagem no GHCR não veio do `Imagens do nó` na `main` nesse commit. Não promova; investigue quem gravou a tag.                             |
| `não fecha com as chaves do pacote`              | O commit não tem a pública da chave em uso (passo 3) ou `RELEASE_AWS_KEY_ARN` aponta para outra chave.                                      |
| `o KMS assinou com outra chave`                  | `RELEASE_AWS_KEY_ARN` diferente da chave que respondeu. Confira a saída `github_environment`.                                               |
| `o KMS da AWS recusou a assinatura`              | O papel não entrou (o token não fecha com as condições do papel: outro arquivo, outra branch, outro environment) ou a chave foi trocada.    |
| `A tag node-vX.Y.Z já existe`                    | Versões não se reaproveitam: escolha outro número.                                                                                          |
| Falha só no job `publicar` (rede, API do GitHub) | **Re-run failed jobs**: ele aceita a tag que ele mesmo criou no mesmo commit.                                                               |

## Conferir uma versão à mão (auditoria, também para o cliente)

Num clone do repositório, num commit em que você confia (as chaves são as de lá, nunca as do pacote baixado):

```bash
gh release download node-vX.Y.Z --repo williandotdev/verax-control --dir /tmp/versao
bash infra/node/bin/verify-release.sh /tmp/versao/manifest.json /tmp/versao/manifest.json.sig infra/node/keys
sha256sum /tmp/versao/verax-node.tar.gz && jq -r .package.sha256 /tmp/versao/manifest.json   # iguais
# O pacote se refaz do commit, byte a byte:
bash scripts/node-release.sh package "$(jq -r .version /tmp/versao/manifest.json)" /tmp/refeito.tar.gz
sha256sum /tmp/refeito.tar.gz
# A origem das imagens (com --bundle-from-oci, sem a API do GitHub):
gh attestation verify "oci://$(jq -r .images.api /tmp/versao/manifest.json)" --repo williandotdev/verax-control \
  --signer-workflow williandotdev/verax-control/.github/workflows/imagens.yml --source-ref refs/heads/main \
  --source-digest "$(jq -r .version /tmp/versao/manifest.json)" --deny-self-hosted-runners
```

## Quem usa o release hoje: a instalação sem operador (PR-N7)

O nó de cliente gerenciado se instala no primeiro boot a partir deste release (`docs/ARQUITETURA.md`, "Instalação sem
operador"): o Terraform do tenant põe a versão (`node_version`) e o SHA-256 do pacote (`node_package_sha256`) nos
metadados da VM, e o script de boot leva o verificador e as chaves de `infra/node/keys` do commit em que o Terraform
rodou. A VM baixa `manifest.json`, `manifest.json.sig` e `verax-node.tar.gz` daqui, confere a assinatura antes de ler o
manifesto e o SHA-256 antes de abrir o pacote, e instala com os digests do manifesto. Os nós novos nascem na versão
que o plano de controle mandar; os que já estão no ar mudam pela atualização da frota (abaixo).

## Atualização da frota: o atualizador do host

Desde 16/11/2026 (decisão do responsável), os nós no ar se atualizam sozinhos, pela versão que o plano de controle pede
em cada VM ("Promover para a frota", no console: `docs/runbooks/console-do-responsavel.md`). Quem instala é o próprio
host, com o `infra/node/bin/update.sh` que o `install.sh` deixa em `/opt/verax/bin` e o `verax-update.timer` (a cada
5 min). Vale igual para a célula e para o nó dedicado: sem SSH, sem porta de entrada e sem credencial nova na VM.

**O pedido** fica nos metadados da instância, gravados pelo `cp-worker` (`instances.setMetadata`; o Terraform do módulo
`node` ignora estas chaves, `ignore_changes`):

| Chave                        | Valor                                                                                    |
| ---------------------------- | ---------------------------------------------------------------------------------------- |
| `verax-node-release`         | A versão desejada, `node-vX.Y.Z`                                                         |
| `verax-node-release-sha256`  | O SHA-256 do pacote, lido do manifesto assinado no bucket de releases                    |
| `verax-node-release-request` | O id do pedido (a rodada e a tentativa): o host nunca roda o mesmo pedido duas vezes     |
| `verax-node-release-intent`  | `upgrade` (padrão) ou `rollback`: só com `rollback` o host aceita uma versão mais antiga |
| `verax-update-window`        | Opcional: `HH:MM-HH:MM` no horário de Brasília (pode passar da meia-noite)               |

**O que o host faz** com um pedido novo, parando no primeiro problema **sem ter mexido no nó**: confere cada valor
dos metadados; recusa voltar de versão sem `rollback` (`downgrade_refused`; um nó instalado pelo `deploy.sh`, só com o
commit, não tem ordem, e o pedido segue); espera a janela de manutenção e a instalação sem operador (a trava e o
marcador `installing` do `boot-install.sh`); baixa o manifesto e a assinatura do release do GitHub e confere a
assinatura com o verificador e as chaves **que já estão no host** (`/opt/verax/bin/verify-release.sh` e
`/opt/verax/keys`, copiados para a memória antes de tudo), nunca com as do pacote novo; confere o manifesto (a versão,
o commit, os digests e o SHA-256 do pacote igual ao do pedido), baixa o pacote e confere o SHA-256, os caminhos e as
imagens de terceiros dos compose; baixa as imagens pelo digest (o Verax do `IMAGES_REPOSITORY` do `node.conf`, terceiros
da origem); faz o backup do banco (o `backup.sh` de todo dia); e guarda o que está instalado (`/opt/verax`, o
`images.env` e as unidades `verax-*` do systemd, em `/var/lib/verax/update/previous.tar`). Só então roda o `install.sh`
do pacote novo, com os digests do manifesto e `--release`, sem `--config` (o `node.conf` é o do nó), e espera o nó de
pé: o `verax-node` ativo, o `verax-wazuh` no standard e a API respondendo `/health/ready` (de dentro do contêiner, pelo
Compose; até 10 min).

**A volta automática.** Se o `install.sh` ou a conferência falham, o host para as unidades que a versão nova trouxe,
põe de volta o que guardou, reinicia o nó e confere de novo: `rolled_back` (com o código da falha), ou
`rollback_failed` se nem a versão anterior subir (o responsável entra no nó). **O banco não volta:** as migrations só
andam para a frente e são aditivas, a regra de sempre da volta de versão do nó (`docs/runbooks/no-verax.md`); o backup
feito antes é o ponto de restauração manual. Um pedido que falhou não é tentado de novo: o plano de controle manda
outro id (o "tentar de novo" do console).

**O andamento** vai para os guest attributes do espaço `verax/` (o `cp-worker` já os lê, CP-10), só versões, o id e
códigos. As chaves são `verax/update-*` (a GCP aceita um nível só abaixo do espaço, então `update-state` e não
`update/state`):

| Atributo               | Valor                                                                                                                                                                                            |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `verax/update-state`   | `accepted`, `waiting_window`, `waiting_install`, `downloading`, `verifying`, `pulling`, `backing_up`, `installing`, `checking`, `ok`, `failed`, `rolling_back`, `rolled_back`, `rollback_failed` |
| `verax/update-release` | A versão pedida                                                                                                                                                                                  |
| `verax/update-request` | O id do pedido, gravado depois do estado (o plano de controle nunca vê o id novo com o estado do pedido anterior)                                                                                |
| `verax/update-from`    | A versão de antes (o release, ou o commit de um nó do `deploy.sh`)                                                                                                                               |
| `verax/update-error`   | O código da falha                                                                                                                                                                                |

Códigos: `metadata_invalid`, `downgrade_refused`, `dependencies_failed` (o `jq`), `release_download_failed`,
`release_signature_invalid`, `release_verifier_failed`, `release_manifest_invalid`, `package_sha256_mismatch`,
`package_invalid`, `images_repository_mismatch`, `image_pull_failed`, `backup_failed`, `snapshot_failed`,
`install_state_invalid`, `install_failed`, `node_start_failed` e `health_failed`.

**Diagnóstico:** o resumo está nos guest attributes (`gcloud compute instances get-guest-attributes VM --zone ZONA
--query-path=verax/`) e no console; o detalhe, no `journalctl -u verax-update` e em `/var/lib/verax/update/status`
(com o acesso de operador).

**Primeira vez em cada nó.** O atualizador chega com o `install.sh` de uma versão que já o tenha: um nó instalado antes
dele precisa de uma atualização pelo caminho antigo (o `deploy.sh`, ou um nó novo); depois disso, a frota cuida. Sem
pedido nos metadados (o nó da Verax, a homologação), o timer roda e sai sem gravar nada.

## Como o nó na nuvem do cliente vai usar (SH-05 e SH-06, a fazer)

- **Instalação (SH-05):** o instalador clona a tag, confere o manifesto com as chaves dessa tag e o SHA-256 do pacote,
  e o `node.conf` leva `IMAGES_REPOSITORY=ghcr.io/williandotdev/verax-control`: o `install.sh` já monta
  `$IMAGES_REPOSITORY/api@<digest>` e, desde o PR-N7, não configura o ajudante do `gcloud` para o `ghcr.io` (o pull é
  anônimo).
- **Atualização (SH-06):** o par manifesto e assinatura chega pela renovação da licença. O host instala o verificador
  e as chaves do pacote em `/opt/verax`, confere a assinatura com eles, recusa uma `version` mais antiga que a
  instalada (sem pedido explícito de voltar), baixa o pacote e confere o SHA-256, puxa as imagens pelo digest (Verax
  no GHCR, terceiros na origem, tudo sem login) e roda o `install.sh` com os digests do manifesto.
- **Gerenciado:** o nó lean da Verax continua no Artifact Registry e no `deploy.sh`. Os nós de clientes na GCP da
  Verax e a célula se instalam pelo release (ou pelo `deploy.sh`, a célula) e se atualizam pela frota (acima). O
  atualizador do host é o mesmo desenho do SH-06; no modo próprio, o pedido chegará pela licença, e não pelos
  metadados.

## Troca e revogação da chave

O KMS da AWS não faz rotação automática de chave assimétrica. A troca é planejada, com uma chave nova (no KMS da AWS,
cada chave assimétrica tem um único par):

1. Crie a chave nova no `infra/aws/envs/release` (um segundo `aws_kms_key` com o mesmo desenho, ou a troca do atual
   depois do passo 4) e grave a pública no repositório (`release-node-manifest-aws-v2.pem`, e a cópia em
   `release-keys.ts`), por PR.
2. Publique pelo menos uma versão, ainda assinada com a chave atual, cujo pacote leve as duas públicas. Os nós passam a
   confiar nas duas.
3. Troque `RELEASE_AWS_KEY_ARN` no environment pela chave nova (e a política do papel, que só assina com a chave do
   Terraform).
4. Numa versão seguinte, tire a pública antiga do repositório e desative a chave antiga
   (`aws kms disable-key --key-id ...`).

**Chave comprometida:** desative a chave na hora (`aws kms disable-key`). Os nós só aceitam as chaves que já têm: se
não houver outra pública fixada no pacote instalado, eles não aceitam mais nenhuma versão até uma reinstalação ou uma
troca de pacote assistida. Por isso a recomendação (ainda não feita) é fixar desde já uma segunda chave, criada e logo
desativada, como reserva.

**A chave antiga do Cloud KMS** (`release-node-manifest-v1.pem`) assinou até a `node-v1.6.0`. Ela sai do pacote quando
nenhum nó instalado depender dela; o `infra/gcp/envs/release` fica no repositório até a GCP ser desligada.
