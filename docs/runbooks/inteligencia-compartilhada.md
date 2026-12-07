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

No SSM da conta Plataforma, como `SecureString`: `/verax-cp/worker/SHARED_INTEL_SIGNING_KEY` com o conteúdo do
`shared-intel.pem` (o PEM inteiro). Depois apague o arquivo local.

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
- no painel de um cliente, **Fontes e regras > Regras de detecção**, o quadro "Proteção compartilhada da Verax": "Ligada"
  com a quantidade de indicadores, ou "Ligada, esperando a primeira lista" até a primeira sincronização com a lista.

## Trocar a chave

1. Gere o par novo (passo 1) e fixe o `x` novo **junto** com o antigo (passo 2); publique a versão e espere a frota
   atualizar.
2. Troque o PEM no SSM (passo 3) e faça o deploy do plano de controle: a lista seguinte sai com a chave nova.
3. Num PR seguinte, tire o `x` antigo.

## Desligar

`SHARED_INTEL_ENABLED=false` e o deploy. Na próxima chamada de cada nó, o plano de controle apaga o que ele tinha mandado
e responde `contribute: false`; o nó para de mandar. A lista que cada nó já tem vale até o `notAfter` dela (7 dias) e
depois deixa de valer sozinha.

## O nó na AWS

O nó gerenciado na AWS (`NODE_PLATFORM=aws`) ainda não sincroniza com o plano de controle: ele não manda nem recebe a
lista até essa identidade existir (uma entrega à parte).
