# Subdomínio público de um cliente

Desde 10/12/2026, o endereço de um cliente pode ser diferente do slug. O **slug** é o id interno e não muda: o prefixo
do SSM (`/verax/nodes/<nome>`), a etiqueta `verax-node` da EC2, os nomes `vx-<slug>` (o túnel, a VM, os cofres) e o
registro no plano de controle. O **subdomínio público** é o que aparece para fora:

- o painel, em `https://<subdomínio>.control.veraxsistemas.com.br`;
- a API, em `https://api-<subdomínio>.veraxsistemas.com.br`;
- o remetente dos e-mails do nó, `nao-responda@<subdomínio>.control.veraxsistemas.com.br`.

Sem subdomínio gravado, o endereço é o slug: todos os clientes de antes continuam como estavam. Desenho em
`docs/ARQUITETURA.md` ("Subdomínio público: o endereço separado do slug").

## O que o console faz e o que não faz

No detalhe do cliente (console → Clientes → o cliente), o quadro **Endereço público** mostra o subdomínio, o painel e a
API, cada um com o botão de copiar, e os subdomínios anteriores. **Registrar subdomínio público…** grava o rótulo novo:

- só o responsável pela Verax (a sessão do console), com a confirmação pelo slug;
- auditado (`tenant.public_subdomain_changed`, com quem, quando, o de antes e o novo), e o de antes fica na lista
  "Subdomínios públicos anteriores" do detalhe, com a data e quem trocou;
- **idempotente:** registrar de novo o mesmo rótulo responde "Nada mudou" e não grava nada. A ordem com a
  infraestrutura não importa para o console: os registros novos podem já existir e os antigos já ter sido apagados.

Depois do registro, o plano de controle usa o subdomínio em tudo que monta endereço: o painel e a API na lista e no
detalhe do console, o **Entrar no painel** (a entrada única começa em `api-<subdomínio>`), a rodada da frota (o painel
publicado em `sites/<subdomínio>/` e a saúde conferida em `api-<subdomínio>`), a volta do Cloudflare por OAuth (para o
painel do subdomínio), os e-mails e a página de status do plano de controle e, na GCP, o provisionamento e a exclusão
(o DNS de todos os rótulos do cliente, o de agora e os anteriores).

**O registro não mexe em nada fora do plano de controle:** nem no DNS, nem no túnel, nem na pasta do painel, nem no SSM,
nem no node.conf, nem na lista `SSO_REDIRECT_URIS`. Na AWS, o plano de controle não tem permissão para nada disso: os
passos abaixo são à mão.

## Escolher o rótulo

- Use o **Gerar** do console: no **Registrar subdomínio público…** do detalhe (só preenche o campo; nada é gravado até a
  confirmação) ou no campo **Subdomínio público** do cadastro. São 8 caracteres, de `a` a `z` e de `0` a `9`, começando
  por letra, sorteados no plano de controle e conferidos no registro na hora. Nunca o nome do cliente nem algo que
  lembre ele.
- A sugestão não reserva o nome. Com a troca de um cliente no ar, gere, anote e use o mesmo rótulo nos passos abaixo; se
  outro cliente o tomar no meio (raro), o registro recusa e é só gerar outro.
- O console recusa (409 `public_subdomain_unavailable`, "Este subdomínio não está disponível") o nome reservado
  (`admin`, `api`, `control`, `www` e os outros de `RESERVED_SLUGS`), os rótulos da própria Verax que o plano de
  controle conhece pela configuração (o console, o site, a demonstração, o slug do nó da Verax) e o slug ou o
  subdomínio, de agora ou de antes, de outro cliente. Recusado: gere outro.
- Um rótulo registrado fica do cliente para sempre (também depois de trocado): nenhum outro cliente o recebe.

## Trocar o endereço de um cliente no ar (nó na AWS)

Nos comandos, `ANTIGO` é o endereço de hoje (o slug, para quem nunca trocou), `NOVO` é o rótulo sorteado e `<prefixo>`
é o do SSM do nó. A ordem deixa o endereço novo pronto antes da virada e só apaga o antigo no fim.

1. **O painel novo.** Publique o bundle da versão do nó na pasta nova, como em `painel-na-aws.md` ("Publicar o painel de
   um cliente"), com `--tenant NOVO`, e confira pela CloudFront antes do DNS (o `curl --connect-to` do mesmo roteiro): a
   CSP tem de citar `https://api-NOVO.veraxsistemas.com.br`.
2. **O DNS do painel.** No Cloudflare (zona `veraxsistemas.com.br`), `NOVO.control` como `CNAME` para o
   `distribution_domain_name` da distribuição dos painéis, **sem proxy** (nuvem cinza).
3. **A API.** No túnel do cliente (o nome `vx-<slug>` fica), acrescente o hostname público `api-NOVO.veraxsistemas.com.br`
   com o mesmo serviço do `api-ANTIGO`. O registro `api-NOVO` (`CNAME` para `<id do túnel>.cfargotunnel.com`, com
   proxy) o painel do Cloudflare cria junto com o hostname; confira que ele existe. Depois:
   `curl -sS https://api-NOVO.veraxsistemas.com.br/health` responde 200.
4. **O nó.** No SSM, troque `<prefixo>/config/web-origin` para `https://NOVO.control.veraxsistemas.com.br` e
   `<prefixo>/config/api-origin` para `https://api-NOVO.veraxsistemas.com.br`. Se existir `<prefixo>/config/mail-from`,
   troque para `nao-responda@NOVO.control.veraxsistemas.com.br` (sem ele, o instalador deriva do `web-origin`). Rode
   `sudo bash verax-install.sh --aws <prefixo>` com o instalador da versão do SSM (`no-na-aws.md`, "Mudar a
   configuração"): o node.conf é reescrito e o nó reinicia. **É a virada:** a partir daqui, o nó só aceita o painel
   novo, e quem estava no endereço antigo entra de novo pelo novo.
5. **A entrada única.** Acrescente `https://api-NOVO.veraxsistemas.com.br/v1/auth/sso/callback` à lista
   `SSO_REDIRECT_URIS` do console (o antigo sai no passo 8).
6. **O registro no console.** No detalhe do cliente, **Registrar subdomínio público…**, digite `NOVO`, leia a lista do
   aviso e confirme com o slug. O console responde "Subdomínio público registrado: NOVO (antes: ANTIGO)". Repetir não
   faz mal.
7. **Conferir:** o painel abre em `https://NOVO.control.veraxsistemas.com.br` e o login funciona; o **Entrar no painel**
   do console abre o nó; `curl -sS https://api-NOVO.veraxsistemas.com.br/health/ready` responde 200.
8. **Apagar o antigo:** o hostname `api-ANTIGO` do túnel, os registros `api-ANTIGO` e `ANTIGO.control` do Cloudflare, a
   pasta `sites/ANTIGO/` do bucket dos painéis (`aws s3 rm --recursive`; as versões ficam 30 dias no bucket) e o retorno
   `api-ANTIGO` da lista `SSO_REDIRECT_URIS`.
9. **Avisar o cliente:** o endereço novo e que o antigo **deixou de funcionar** (favoritos, links de e-mails antigos e
   qualquer integração dele que chame `api-ANTIGO`).

Antes do registro (passo 6), a rodada da frota ainda publicaria o painel em `sites/ANTIGO/` e conferiria a saúde em
`api-ANTIGO`: não rode a frota no meio da troca.

## Cliente novo

No cadastro (console → Clientes → Novo cliente), **Gerar** no campo **Subdomínio público**. O cliente nasce com ele, e
o endereço é esse desde o começo:

- **Na GCP**, o provisionamento cria o DNS, o túnel e o domínio do site pelo subdomínio público (o nome dos recursos
  continua `vx-<slug>`).
- **Na AWS**, a instalação é à mão: use o subdomínio público em `config/web-origin` e `config/api-origin` do SSM
  (`no-na-aws.md`), na pasta do painel (`--tenant <subdomínio>`), no DNS, no hostname do túnel e no retorno da
  `SSO_REDIRECT_URIS`. Não grave `config/mail-from`: o instalador deriva o remetente do `web-origin`.

Campo vazio: o endereço é o slug, como antes.

## Voltar ao endereço anterior

O console aceita o slug do próprio cliente e os subdomínios anteriores dele. Refaça os passos com `NOVO` no lugar do
endereço anterior e registre-o no console.

## Fora deste roteiro

- **Cliente na célula compartilhada:** o endereço é o slug (a célula amarra cada pedido ao cliente pelo `Host`, na
  tabela `TenantHost`), e o console recusa o registro (`not_allowed`).
- **Nó na GCP:** o mesmo registro no console; o DNS, o túnel, o domínio do site no Firebase Hosting e o `WEB_ORIGIN` e
  o `API_ORIGIN` do nó são trocados à mão, na mesma ordem.
- **O remetente do plano de controle** (`MAIL_FROM_NODES`) é fixo e não leva o slug nem o subdomínio.
