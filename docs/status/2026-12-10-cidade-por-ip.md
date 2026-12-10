# Cidade e estado por endereço IP, offline (base DB-IP Lite) (10/12/2026)

- **Por quê:** a tela Bloqueios vai mostrar a cidade e o estado de cada IP bloqueado, sem que nenhum IP saia do nó. Esta
  entrada é a primeira parte: a tabela e a consulta. A tela e o motivo do bloqueio vêm na PR seguinte.
- **O que mudou:** a API ganha `sharedIpCity()` (`apps/api/src/geo/ip-city.ts`), que diz o país, o estado e a cidade de um
  endereço, em memória, com a base DB-IP Lite (CC BY 4.0; a tela que mostrar a cidade leva o crédito "IP Geolocation by
  DB-IP" com o link). Ainda sem uso no código.
- **Tamanho e escolha:** o binário compacto tem 13,6 MB (34,2 MB sem o gzip) e muda inteiro todo mês: grande demais para o
  git de um repositório público. Fica fora do git: sobe para o release de dados `dados-ip-city-2026-12` (pré-release) e a
  imagem da API o baixa na montagem, com o SHA-256 fixado no Dockerfile (o mesmo dos metadados, conferido por teste).
- **Memória e desempenho** (`scripts/bench-ip-city.mjs`): só a API carrega, na primeira consulta; o worker, nada. Carga de
  0,55 a 0,6 s, 36 MB de arrays fora do heap (44 MB de RSS a mais); o caminho numérico não aloca e faz uns 2 milhões de
  consultas IPv4 por segundo.
- **País divergente:** vence o `user-country` (o das outras telas); quando a DB-IP diz outro país, a cidade e o estado
  não aparecem; quando o `user-country` não sabe, vale o da DB-IP (`apps/api/src/geo/data/README.md`).
- **Arquivos:** `apps/api/src/geo/ip-city.ts`, `ip-city-format.ts`, `data/ip-city-meta.ts`, `data/README.md`;
  `scripts/update-ip-city.mjs` (gerador offline), `scripts/bench-ip-city.mjs`; `apps/api/Dockerfile`, `.gitignore`,
  `.dockerignore`, `scripts/test-api-image.sh`; `docs/ARQUITETURA.md` (seção "Cidade e estado de um endereço IP").
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** `ip-city.test.ts` (tabela sintética: toda fronteira conferida contra a busca direta, IPv4 mapeado e NAT64,
  reservados, corrupções recusadas), `update-ip-city.test.ts` (o gerador de ponta a ponta e as recusas) e
  `ip-city.data.test.ts` (o Dockerfile e os metadados dizem o mesmo arquivo; com a tabela na máquina, a tabela real
  inteira). Com a tabela real: tudo passou na máquina.
- **Definição de pronto:** testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** nenhum nesta parte (o CI monta a imagem e confere que ela abre a tabela).
- **Riscos e pendências:** a base precisa de release novo a cada atualização (passo a passo no README da pasta). Num nó
  `lean`, a API tem 320 MB de limite: os 44 MB entram só quando alguém abre a tela que usa a cidade.
