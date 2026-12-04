# Reputação de endereço IP: fontes e licenças

Conferidas em 03/12/2026. Os arquivos (`ip-reputation.bin.gz`, formato em `../ip-reputation-format.ts`, e
`ip-reputation-meta.ts`, com a data, o SHA-256 de cada fonte e do arquivo e as contagens) são gerados juntos e não se
editam à mão. A consulta é só em memória: nenhum endereço sai do nó.

## Incluídas

| Fonte                                                                                                                           | O que dá                                                                          | Licença                                                                                                                                                                                                                                                                                                                                                                                               | Atualização na fonte                      | Tamanho (03/12/2026)                           |
| ------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- | ---------------------------------------------- |
| [`origin-asn`](https://github.com/sapics/ip-location-db) do projeto sapics/ip-location-db (de dados públicos de BGP e dos RIRs) | ASN e nome da organização de cada faixa, IPv4 e IPv6                              | Domínio público, pela PDDL (Open Data Commons Public Domain Dedication and License v1.0). Uso livre, sem atribuição; a origem fica aqui por clareza.                                                                                                                                                                                                                                                  | Diária                                    | 447.891 faixas IPv4, 128.651 IPv6, 96.699 ASNs |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (`drop_v4.json` e `drop_v6.json`)                    | Redes sequestradas ou de operadores criminosos ("não rotear nem aceitar tráfego") | Gratuita "para qualquer uso" (FAQ da DROP). Condição da Spamhaus para uso em produto: dar o crédito a The Spamhaus Project e manter a data e o aviso de direitos autorais com os dados (ficam em `ip-reputation-meta.ts`, campo `lists`). Os termos ([drop/terms](https://www.spamhaus.org/drop/terms/)) reservam os direitos sobre a base e proíbem usar o nome "Spamhaus" em material de marketing. | Diária (baixar no máximo uma vez por dia) | 1.759 redes IPv4 e 90 IPv6                     |
| Saídas da rede Tor ([`torbulkexitlist`](https://check.torproject.org/torbulkexitlist), do Tor Project)                          | Os endereços que eram saída da rede Tor no dia                                    | Os dados do Tor Metrics, onde a lista também é arquivada (CollecTor, `exit-lists`), são CC0 ("the Tor Project has waived all copyright and related or neighboring rights in the data"). A lista é publicada justamente para serviços identificarem tráfego do Tor.                                                                                                                                    | A cada 40 minutos, mais ou menos          | 1.284 endereços IPv4, nenhum IPv6              |

Desde 10/04/2024 a antiga **EDROP** faz parte da DROP (a Spamhaus pede para usar só a DROP): não há arquivo separado.

## De fora, e por quê

| Fonte                                                                   | Por que ficou de fora                                                                                                                                                                                                                                                                                                                                  |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [FireHOL level1](https://iplists.firehol.org/?ipset=firehol_level1)     | É uma soma de outras listas (DShield, Feodo, fullbogons e a própria DROP) sem licença própria ("IP Lists are a property of their maintainers"). A DShield publica a `block.txt` sob CC BY-NC-SA 2.5 (não comercial); a fullbogons, da Team Cymru, não tem licença que permita redistribuir. A parte útil e de licença clara (a DROP) já está incluída. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) (abuse.ch)    | A licença permitiria (CC0 para uso comercial e não comercial, termos de uso da abuse.ch, seção 3.4), mas a lista recomendada tem 1 endereço, parada desde 04/03/2026: não acrescenta nada hoje. Entra num gerador futuro se voltar a ter conteúdo.                                                                                                     |
| SSL Blacklist (abuse.ch)                                                | A lista de IPs foi descontinuada em 03/01/2025.                                                                                                                                                                                                                                                                                                        |
| `geolite2-asn` (MaxMind) e `dbip-asn` (DB-IP)                           | Exigem aceitar a licença da MaxMind ou dar atribuição com link para a DB-IP em toda tela; a `origin-asn` (domínio público) cobre o mesmo.                                                                                                                                                                                                              |
| Classificação de rede (hospedagem, residencial, móvel) de bases prontas | Não achamos base pública com licença que permita embutir. A classificação é nossa (`../network-type.ts`): uma lista curta de ASNs conferida à mão e palavras do nome da organização. É aproximada e diz `unknown` quando não sabe.                                                                                                                     |

## Atualizar

A cada versão do nó (as listas mudam todo dia; com mais de 90 dias, a tabela para de dar sinal de lista na severidade e só
mostra os dados no detalhe):

1. Baixe, numa pasta vazia:
   - `origin-asn-ipv4.csv` e `origin-asn-ipv6.csv` de `https://github.com/sapics/ip-location-db/releases/download/latest/<arquivo>`
     e os `.sha256` de `https://github.com/sapics/ip-location-db/releases/download/checksum/<arquivo>.sha256`, e confira;
   - `https://www.spamhaus.org/drop/drop_v4.json` e `https://www.spamhaus.org/drop/drop_v6.json` (uma vez por dia, no máximo);
   - `https://check.torproject.org/torbulkexitlist`.
2. Na raiz do repositório:
   `node scripts/update-ip-reputation.mjs <origin-asn-ipv4.csv> <origin-asn-ipv6.csv> <drop_v4.json> <drop_v6.json> <torbulkexitlist> apps/api/src/reputation/data`.
   O script não acessa a rede e recusa qualquer linha fora das regras (sem escrever nada).
3. Rode os testes de `apps/api/src/reputation` e revise o diff do `ip-reputation-meta.ts` (as contagens mudam pouco de uma
   versão para a outra; salto grande é sinal de fonte errada).

Cada atualização soma cerca de 2,5 MB ao histórico do git.
