# Painel na AWS (S3 e CloudFront)

Na saída da GCP, o painel de cada cliente deixa o Firebase Hosting (num projeto com o faturamento suspenso) e passa a
sair da conta **Verax Plataforma**, em us-east-1. O endereço não muda: `<cliente>.control.veraxsistemas.com.br`, com a
API em `https://api-<cliente>.veraxsistemas.com.br`, como antes.

| No Firebase Hosting                            | Na AWS (`infra/aws/envs/panel`)                                                       |
| ---------------------------------------------- | ------------------------------------------------------------------------------------- |
| Um site por cliente                            | Uma pasta por cliente (`sites/<cliente>/`) num bucket privado, `verax-panel-<conta>`  |
| Um domínio conectado por site                  | Uma distribuição da CloudFront para todos, em `*.control.veraxsistemas.com.br`        |
| A configuração do site (cabeçalhos e rotas)    | As funções `verax-panel-viewer-request` e `verax-panel-viewer-response` da CloudFront |
| A publicação pela API REST (cp-worker, script) | `scripts/panel-deploy-s3.mjs`, pelo AWS CLI                                           |

O bundle é o mesmo: o `panel-<commit>.tar.gz` de cada versão do nó (o build único do `apps/web`, com o SHA-256 no
manifesto assinado). Cada cliente continua na versão do painel da versão do nó dele.

## Como funciona

- **viewer-request** (`infra/aws/envs/panel/functions/viewer-request.js`): tira o cliente do `Host` com a regra do
  subdomínio do painel (`apps/web/src/lib/tenant-address.ts`); qualquer outro endereço, inclusive o
  `dxxxx.cloudfront.net` da própria distribuição, recebe 404. As rotas da aplicação vão para o `index.html`; os arquivos
  (pelas extensões que o deploy publica) passam com o caminho conferido, sem `..`, `%`, barra invertida ou `//`. Tudo
  ganha o prefixo `/sites/<cliente>`: o pedido nunca sai da pasta do cliente, e o cache guarda cada cliente à parte.
- **viewer-response** (`functions/viewer-response.js`): os mesmos cabeçalhos que o Firebase Hosting punha, gerados da
  mesma função (`firebaseHostingConfig`, em `apps/web/src/hosting.ts`): CSP com a API do cliente do `Host`, HSTS de dois
  anos, anti-iframe e afins; `Cache-Control: no-cache` no `index.html` e nos arquivos da raiz, e um ano, imutável, em
  `/assets/` (nomes com hash). A linha `HEADER_RULES` é gerada por `scripts/panel-cloudfront-function.mjs`, e o teste
  `apps/web/src/hosting-cloudfront.test.ts` falha quando a configuração do painel muda e a função não.
- **Cache da CloudFront:** respeita o `Cache-Control` de cada arquivo (gravado pelo deploy): o `no-cache` é revalidado
  no S3 a cada pedido, e `/assets/` fica no cache por até um ano. Nem cookie, nem cabeçalho, nem query string entram na
  chave ou chegam ao S3.

## Segurança

- **Bucket privado:** bloqueio de acesso público, ACL desligada, versões (a anterior fica 30 dias), cifragem SSE-S3 e
  recusa de qualquer acesso sem TLS. Só a distribuição dos painéis lê (Origin Access Control com sigv4 e a política com o
  `AWS:SourceArn` dela), e só em `sites/`.
- **Distribuição:** só HTTPS (HTTP é redirecionado), TLS 1.2 no mínimo (`TLSv1.2_2021`), SNI, só `GET` e `HEAD`,
  HTTP/3 e IPv6. O certificado curinga é do ACM, validado por DNS e renovado pelo ACM enquanto o registro existir.
- **Deploy:** o bundle só é lido depois de o SHA-256 bater com o do manifesto; cada arquivo vai com o SHA-256 conferido
  pelo S3; antes de enviar, o script confere que a função no ar tem os cabeçalhos do bundle. Nenhuma credencial passa
  pelo script: o AWS CLI usa a do ambiente.
- **Sem WAF e sem log de acesso**, com o motivo no código (`#checkov:skip`): o conteúdo é o bundle público do painel; os
  dados ficam na API de cada cliente, que tem a proteção e os logs dela (o nó e o Cloudflare).

## Primeira subida

Com a credencial da conta Verax Plataforma e o bucket de estado dela (o mesmo de `infra/aws/envs/release`). O ID da
conta e o nome do bucket vão na linha de comando, nunca num arquivo do repositório.

```bash
cd infra/aws/envs/panel
export AWS_PROFILE=PERFIL_DA_PLATAFORMA
terraform init -backend-config="bucket=BUCKET_DE_ESTADO_DA_PLATAFORMA"

# 1. Só o certificado, para ter o registro de validação.
terraform apply -var account_id=ID_DA_CONTA_PLATAFORMA -target=aws_acm_certificate.panel   # 1 to add
terraform output -json certificate_validation_records
```

2. No Cloudflare (zona `veraxsistemas.com.br`), crie o registro da saída: tipo `CNAME`, o `name` (o Cloudflare aceita o
   nome completo) e o `value`, **sem proxy** (nuvem cinza). Ele fica para sempre: é por ele que o ACM renova o
   certificado. Se a zona tiver registros CAA, um deles precisa autorizar a Amazon (`0 issue "amazon.com"`), ou o ACM
   não emite.
3. O resto:

```bash
terraform plan -var account_id=ID_DA_CONTA_PLATAFORMA    # Plan: 13 to add, 0 to change, 0 to destroy.
terraform apply -var account_id=ID_DA_CONTA_PLATAFORMA   # espera o ACM emitir e a distribuição subir (alguns minutos)
terraform output -raw distribution_domain_name           # dxxxx.cloudfront.net, o destino do CNAME de cada painel
terraform output -raw deploy_args                        # --bucket ... --distribution ... --function ...
```

Se o `apply` parar esperando o certificado, o registro de validação ainda não chegou ao ACM: confira o registro no
Cloudflare e rode o `apply` de novo.

## Publicar o painel de um cliente

O painel de cada cliente é o da versão do nó dele. Baixe o bundle e o manifesto do release dessa versão e confira a
assinatura do manifesto com as chaves do repositório antes de usar o SHA-256 dele:

```bash
dir=$(mktemp -d)
gh release download node-vX.Y.Z --repo williandotdev/verax-control --dir "$dir" \
  --pattern 'panel-*.tar.gz' --pattern 'manifest.json' --pattern 'manifest.json.sig'
bash infra/node/bin/verify-release.sh "$dir/manifest.json" "$dir/manifest.json.sig" infra/node/keys   # OK release-...
sha=$(node -p "require(process.argv[1]).panel.sha256" "$dir/manifest.json")
args=$(terraform -chdir=infra/aws/envs/panel output -raw deploy_args)

# Na raiz do repositório (Node 24), com a credencial da Plataforma no ambiente. Primeiro o plano, depois de verdade:
node scripts/panel-deploy-s3.mjs --tenant CLIENTE $args --bundle "$dir"/panel-*.tar.gz --sha256 "$sha" --dry-run
node scripts/panel-deploy-s3.mjs --tenant CLIENTE $args --bundle "$dir"/panel-*.tar.gz --sha256 "$sha"
```

O script envia os arquivos (o `index.html` por último), apaga da pasta do cliente o que não é desta versão (fica como
versão anterior no bucket por 30 dias) e invalida na CloudFront os arquivos sem hash. Se a função no ar não tiver os
cabeçalhos do bundle, ele para antes de enviar qualquer coisa (veja "Quando a CSP do painel muda").

Antes de mexer no DNS, confira o painel pela CloudFront com o endereço de verdade (o certificado curinga já vale):

```bash
dominio=$(terraform -chdir=infra/aws/envs/panel output -raw distribution_domain_name)
curl -sSI https://CLIENTE.control.veraxsistemas.com.br/ \
  --connect-to "CLIENTE.control.veraxsistemas.com.br:443:$dominio:443" |
  grep -iE '^(HTTP|content-security-policy|strict-transport-security|cache-control)'
# HTTP/2 200; a CSP com connect-src 'self' https://api-CLIENTE.veraxsistemas.com.br; cache-control: no-cache
```

### DNS no Cloudflare (a virada)

Com o painel conferido, troque o registro do cliente: `CLIENTE.control` vira um `CNAME` para o
`distribution_domain_name`, **sem proxy** (nuvem cinza; o certificado é o da CloudFront). Um `CNAME` não convive com
outro registro do mesmo nome: apague antes os que o Firebase tinha pedido para ele (A e TXT). Enquanto o DNS propaga,
quem ainda tem o endereço antigo continua caindo no Firebase, com a versão anterior do painel.

## Volta de versão

Publique de novo o bundle da versão anterior (o mesmo comando, com o release anterior e o SHA-256 do manifesto dele). O
deploy põe de volta os arquivos dela e apaga os da versão que saiu. As versões anteriores no bucket (30 dias) são só a
rede de segurança.

## Quando a CSP do painel muda

A função viewer-response é uma só para todos os painéis. Quando uma versão nova muda os cabeçalhos
(`firebaseHostingConfig`), o CI falha em `hosting-cloudfront.test.ts` até a função ser gerada de novo:

```bash
VITE_API_URL='https://api-{tenant}.veraxsistemas.com.br' pnpm --filter @verax/web build
node scripts/panel-cloudfront-function.mjs apps/web/dist-hosting.json
```

Depois do merge, `terraform apply` em `infra/aws/envs/panel` publica a função: os cabeçalhos novos passam a valer para
todos os painéis de uma vez, e só então o deploy aceita os bundles dessa versão. Uma volta para uma versão com outros
cabeçalhos pede, antes, a função daquela versão (o mesmo `apply` a partir do commit dela), também para todos.

## Permissões de quem publica

O deploy usa, na conta Plataforma: `s3:PutObject`, `s3:DeleteObject` e `s3:ListBucket` em `verax-panel-<conta>`
(prefixo `sites/`), `cloudfront:GetFunction` na `verax-panel-viewer-response` e `cloudfront:CreateInvalidation` na
distribuição. O Terraform não cria papel para isso: hoje quem publica é o responsável, com o perfil dele.

## Custo

Dentro do nível gratuito permanente da CloudFront (1 TB de saída, 10 milhões de pedidos e 2 milhões de execuções de
função por mês; cada visita roda as duas funções) e com poucos MB no S3 por cliente. O certificado do ACM é gratuito, e
as primeiras 1.000 invalidações por mês também (cada deploy usa umas sete).

## O que ainda fica para depois

- O provisionamento e a atualização da frota (cp-worker, na GCP) ainda publicam no Firebase Hosting: o painel de um
  cliente novo ou de uma rodada da frota precisa deste deploy à mão até o plano de controle publicar aqui.
- A demonstração (`control.veraxsistemas.com.br`, workflow `Painel`) continua no Firebase: o certificado curinga não
  cobre o domínio sem cliente.
