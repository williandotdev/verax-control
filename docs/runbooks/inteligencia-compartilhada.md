# Inteligência compartilhada: gerar a chave, fixar no nó e ligar

Como a equipe da Verax liga a proteção compartilhada (o indicador de um atacante confirmado num incidente de um cliente
protege os outros, sem dizer de onde veio). Como funciona: `docs/ARQUITETURA.md`, "Inteligência compartilhada".

**Ordem obrigatória:** a linha nova dos Termos e do DPA publicada antes de ligar (rascunho em
`docs/rascunhos/inteligencia-compartilhada-termos-dpa.md`, para revisão do responsável e do jurídico). Sem ela, nenhum
nó manda indicador: o plano de controle nasce com `SHARED_INTEL_ENABLED=false`.

**Confidencialidade:** a chave privada nunca entra no repositório, num ticket ou num chat. Só a parte pública (o `x`) vai
para o código.

## 1. Gerar o par de chaves (uma vez)

Numa máquina de confiança, fora do repositório:

```bash
openssl genpkey -algorithm ed25519 -out shared-intel.pem
openssl pkey -in shared-intel.pem -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d '='
```

A segunda linha imprime o `x` da chave pública (43 caracteres em base64url). Guarde o `shared-intel.pem` só até o passo 3.

## 2. Fixar a chave pública no nó (PR)

Acrescente o `x` em `SHARED_INTEL_PUBLIC_KEYS` (`packages/shared/src/shared-intel.ts`), num PR, e publique uma versão do
nó com ele. Os nós sem essa versão recusam toda lista (`shared_intel_untrusted_key` no log do worker) e seguem sem a
proteção compartilhada, sem outro efeito.

## 3. Guardar a chave privada no plano de controle

No SSM da conta Plataforma, como `SecureString`: `/verax-cp/worker/SHARED_INTEL_SIGNING_KEY` com a chave privada **em
uma linha só**, em DER (PKCS #8) base64url. O `deploy.sh` recusa valor com quebra de linha (o PEM inteiro faria o deploy
parar no meio, depois de já ter regravado os outros arquivos de ambiente). Sem pôr a chave na linha de comando:

```bash
openssl pkey -in shared-intel.pem -outform DER | basenc --base64url -w0 > shared-intel.b64
aws ssm put-parameter --name /verax-cp/worker/SHARED_INTEL_SIGNING_KEY --type SecureString \
  --value file://shared-intel.b64 --overwrite
shred -u shared-intel.b64 shared-intel.pem
```

O cp-worker aceita a chave em DER base64 (ou base64url) e em PEM (`parseEd25519PrivateKey`, como a chave do token
interno); no SSM, só a de uma linha.

Opcional, `/verax-cp/worker/SHARED_INTEL_EXCLUDED_CIDRS` (`String`): os endereços da Verax além dos IPs de saída dos nós
(que o plano de controle já tira sozinho) e os da lista de permissão, separados por vírgula (ex.:
`198.51.100.20/32,203.0.113.0/24`). Nenhum indicador que caia neles é publicado.

## 4. Ligar

`/verax-cp/worker/SHARED_INTEL_ENABLED` = `true` e o deploy do plano de controle (`deploy.sh`, como sempre). O cp-worker
não sobe com a chave ausente ou fora do formato. Se a parte pública não estiver fixada no código, o log diz
`shared_intel_key_not_pinned`.

Conferir:

- no log do cp-worker, `shared_intel_published` a cada hora com `entries`, `contributors` e o que ficou de fora (só
  contagens);
- no log de cada sincronização (`node_sync`), por cliente: `sharedIntelIndicators` (quantos o nó mandou),
  `sharedIntelNew` (quantos não estavam na contribuição anterior: um salto grande pede olhar o cliente) e
  `sharedIntelAccepted` (só o nó gerenciado de cliente, com a identidade da GCP, contribui; o nó na VM do cliente e o da
  Verax só recebem a lista);
- no painel de um cliente, **Fontes e regras > Regras de detecção**, o quadro "Proteção compartilhada da Verax": "Ligada"
  com a quantidade de indicadores, ou "Ligada, esperando a primeira lista" até a primeira sincronização com a lista.
  Desligada, o quadro não aparece.

Lembrete do que a lista faz: todo indicador eleva um degrau a severidade do alerta de origem; os alertas "Indicador
visto em outro cliente da Verax" (990604 e 990605) só saem do indicador confirmado em pelo menos dois outros clientes.

## Trocar a chave

1. Gere o par novo (passo 1) e fixe o `x` novo **junto** com o antigo (passo 2); publique a versão e espere a frota
   atualizar.
2. Troque a chave no SSM (passo 3, em uma linha) e faça o deploy do plano de controle: a lista sai de novo, na hora,
   com a chave nova.
3. Num PR seguinte, tire o `x` antigo.

## Retirar um indicador (emergência)

Um indicador errado ou forjado (um endereço da Verax, de um parceiro, de um serviço de monitoramento) sai da lista sem
desligar o resto:

1. Acrescente o endereço (ou a faixa) em `/verax-cp/worker/SHARED_INTEL_EXCLUDED_CIDRS` (separados por vírgula).
2. Faça o deploy do plano de controle. A configuração nova muda a impressão gravada com a lista (`configHash`), e a lista
   é refeita e assinada de novo na primeira sincronização seguinte, sem esperar a hora; cada nó a recebe na chamada
   seguinte dele (`pollAfterSeconds`) e deixa de usar o indicador.
3. Conferir no log do cp-worker o `shared_intel_published` com `verax` maior (a contagem do que caiu nos IPs de saída
   dos nós e em `SHARED_INTEL_EXCLUDED_CIDRS`).

Se a origem for um cliente que manda endereços que não são de atacante, desligue (abaixo) até entender o caso.

## Desligar

`SHARED_INTEL_ENABLED=false` e o deploy. Na primeira sincronização depois do deploy, o cp-worker apaga a lista publicada
(`sharedIntel/current`) e o que cada cliente tinha mandado (`shared_intel_retired` no log). A cada nó, a resposta diz
`enabled: false`: o nó apaga na hora a lista guardada e para de mandar indicadores (`shared_intel_disabled` no log do
worker do nó), sem esperar o `notAfter`. O quadro some do painel.

## O nó na AWS

O nó gerenciado na AWS (`NODE_PLATFORM=aws`) sincroniza com o plano de controle desde 14/12/2026 (a identidade do papel
da instância, `aws_identity`): ele recebe a lista e não contribui (só o nó gerenciado na GCP contribui; o plano de
controle descarta a contribuição de outra identidade).
