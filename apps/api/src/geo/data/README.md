# Lugar de um endereço IP: fontes e licenças

Duas tabelas, as duas consultadas só em memória: nenhum endereço sai do nó.

## País (`ip-country`)

- **Fonte:** base `user-country` (IPv4 e IPv6) do projeto [sapics/ip-location-db](https://github.com/sapics/ip-location-db).
- **Licença:** domínio público, pela PDDL (Open Data Commons Public Domain Dedication and License). Não exige atribuição;
  a origem fica registrada aqui por clareza.
- **Arquivos:** `ip-country.bin.gz` (a tabela, formato em `../ip-country-format.ts`) e `ip-country-meta.ts` (data, SHA-256
  dos CSV de origem e do arquivo, contagens). Os dois são gerados juntos e não se editam à mão.

Atualizar (a cada versão do nó, ou antes de 180 dias, quando a tabela passa a se dizer velha):

1. Baixe `user-country-ipv4.csv` e `user-country-ipv6.csv` de
   `https://github.com/sapics/ip-location-db/releases/download/latest/<arquivo>` e os `.sha256` de
   `https://github.com/sapics/ip-location-db/releases/download/checksum/<arquivo>.sha256`, e confira.
2. Na raiz do repositório: `node scripts/update-ip-country.mjs <ipv4.csv> <ipv6.csv> apps/api/src/geo/data`. O script não
   acessa a rede e recusa qualquer linha fora das regras. Código novo fora da ISO 3166-1 exige decisão em
   `../country-codes.ts`.
3. Rode os testes de `apps/api/src/geo` e revise o diff do `ip-country-meta.ts` (as contagens mudam pouco de uma versão
   para a outra; salto grande é sinal de fonte errada).

Cada atualização soma cerca de 0,6 MB ao histórico do git.

## Cidade e estado (`ip-city`)

Conferida em 10/12/2026.

- **Fonte:** base `dbip-city` (DB-IP Lite, "IP to City Lite"), IPv4 e IPv6, republicada em CSV pelo projeto
  [sapics/ip-location-db](https://github.com/sapics/ip-location-db/tree/main/dbip-city). A DB-IP a atualiza uma vez por
  mês.
- **Licença:** [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), da [DB-IP](https://db-ip.com). A condição: dar o
  crédito à DB-IP e, numa aplicação web, pôr um link para `https://db-ip.com` em **toda página que mostra ou usa** o
  resultado da base. Usamos o texto sugerido pela DB-IP: **"IP Geolocation by DB-IP"**, com o link. Hoje só a tela
  Bloqueios mostra a cidade e o estado, e ela leva o crédito; tela nova que passar a mostrá-los leva também. A licença
  permite o uso comercial.
- **O que mudamos (a CC BY pede que se diga):** só lemos o país, o estado e a cidade de cada faixa (o CEP, as coordenadas
  e o fuso ficam de fora), o IPv6 vale pelo prefixo /64 e as faixas reservadas ficam sem lugar. O formato é nosso
  (`../ip-city-format.ts`).
- **Arquivos:** `ip-city-meta.ts` (o mês da base, a data, o SHA-256 dos CSV de origem, do arquivo e do conteúdo, as
  contagens e o endereço de onde baixar), no git; e `ip-city.bin.gz`, a tabela, **fora do git** (está no `.gitignore`).
- **Tamanho (2026-12):** 13,6 MB baixados (34,2 MB sem o gzip), 3,4 milhões de fronteiras IPv4 e 3,6 milhões IPv6, 195.948
  lugares em 3.906 estados. Na API, uns 37 MB de memória, carregados na primeira consulta; o worker não a carrega.

### Por que fora do git

A tabela muda inteira todo mês; com 14 MB a cada atualização, o histórico de um repositório público incharia a cada versão
do nó. O arquivo sobe para um release de dados do próprio repositório, `dados-ip-city-AAAA-MM` (pré-release, que não vira o
"latest"), e o `apps/api/Dockerfile` o baixa na montagem da imagem com `ADD --checksum=sha256:...`: se os bytes não forem
os registrados, a montagem falha. O mesmo SHA-256 está no `ip-city-meta.ts`, e a API o confere de novo ao carregar. Um
teste (`../ip-city.data.test.ts`) confere que o Dockerfile e os metadados dizem o mesmo arquivo. Não baixamos do "latest"
da fonte nem do site da DB-IP: os dois mudam todo mês (a DB-IP só guarda o mês atual e o anterior), e a imagem tem de ser
reproduzível.

Fora da imagem (no desenvolvimento e nos testes do CI), a tabela só existe se alguém a gerou; sem ela, a API segue sem a
cidade e o estado (o país continua vindo de `ip-country`).

### País da DB-IP diferente do `user-country`

As duas bases nem sempre concordam. **Vence o `user-country`**, que é o país de todas as outras telas (mapa, relatórios,
alertas): o mesmo endereço não pode aparecer num país aqui e noutro ali. Quando a DB-IP diz outro país, a cidade e o estado
dela não aparecem (seriam de um país diferente do mostrado). Quando o `user-country` não sabe o país, vale o da DB-IP, com
a cidade e o estado dela.

### Atualizar

A cada versão do nó, ou antes de 180 dias (quando a tabela passa a se dizer velha):

1. Baixe, numa pasta vazia fora do repositório, `dbip-city-ipv4.csv.gz` e `dbip-city-ipv6.csv.gz` de
   `https://github.com/sapics/ip-location-db/releases/download/latest/<arquivo>` e os `.sha256` de
   `https://github.com/sapics/ip-location-db/releases/download/checksum/<arquivo>.sha256`, e confira. O mês da base é o
   `dbip_ym` de `https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-city/package.json`.
2. Na raiz do repositório:
   `node --max-old-space-size=6144 scripts/update-ip-city.mjs <ipv4.csv.gz> <ipv6.csv.gz> <AAAA-MM> <pasta de saída>`
   (uns 2 minutos). O script não acessa a rede e recusa qualquer linha fora das regras, sem escrever nada. Código de país
   novo fora da ISO 3166-1 exige decisão em `../country-codes.ts`. Os mesmos CSV dão sempre o mesmo `ip-city.bin.gz`.
3. Suba o arquivo para o release do mês:
   `gh release create dados-ip-city-AAAA-MM <pasta de saída>/ip-city.bin.gz --prerelease --latest=false`, com o crédito nas
   notas ("IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0, adaptada"). Nunca troque o arquivo de um release que já
   existe: a imagem de versões antigas o baixa pelo SHA-256.
4. Copie `ip-city-meta.ts` e `ip-city.bin.gz` para esta pasta (o segundo não vai para o git, mas os testes o usam) e troque
   a linha `ADD --checksum=...` do `apps/api/Dockerfile` pela que o script imprimiu.
5. Rode os testes de `apps/api/src/geo` (com o arquivo presente, `../ip-city.data.test.ts` confere a tabela inteira) e
   revise o diff do `ip-city-meta.ts` (as contagens mudam pouco de um mês para o outro; salto grande é sinal de fonte
   errada).
