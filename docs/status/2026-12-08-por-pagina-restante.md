# "Por página" no resto do painel e a tabela das fontes da conta AWS em páginas (08/12/2026)

- **Por quê:** as duas pendências da padronização das tabelas (`2026-12-08-tabelas-rolagem-paginacao.md`): o tamanho
  da página ainda não estava nas telas de cadastro nem nas listas de Detecções, e a tabela das fontes autorizadas da
  conta AWS (até 2.000 linhas) só rolava.
- **O que mudou:**
  - **"Por página" (10, 25, 50 ou 100) com `por_pagina` na URL**, no mesmo desenho de agentes e auditoria: Clientes,
    Usuários, Contas cloud, Lista de proteção e Exceções (o padrão continua 20; trocar o tamanho volta à primeira
    página; passar de página mantém o tamanho, e o resto do endereço fica). `withPaging` (`lib/use-client-page.ts`)
    monta a URL nas cinco.
  - **Exceções amplas** (a seção abaixo das exceções, com os casos ligados): o "Por página" também, com a página e o
    tamanho na própria tela, como os riscos aceitos em Correções (a URL é da lista de cima).
  - **Detecções:** casos, alertas, incidentes e vulnerabilidades (a lista corrida e os grupos) com o "Por página"; o
    tamanho fica na URL (`por_pagina`, em `DETECTION_PARAMS`) e vale para as quatro listas; mudar a visão, a ordem ou
    um filtro mantém o tamanho, e o "Limpar filtros" não o conta como filtro. No celular, o seletor tem 44 px (E-11).
  - **Teto de cada rota (conferido no código e no histórico):** todas usam `withPagination`, com `MAX_PAGE_SIZE = 100`
    desde a #3 (01/11), e nasceram assim: `/v1/tenants`, `/v1/users`, `/v1/cloud-accounts`,
    `/v1/protected-resources` e `/v1/alert-exceptions` (#10), `/v1/findings` (#19), `/v1/detections` (#137),
    `/v1/cases` e `/v1/cases/groups` (#211, a página limitada a 10.000, o tamanho a 100) e `/v1/scoped-exceptions`
    (#215). Nenhum nó, de nenhuma versão, recusa 100; nenhuma rota tem teto menor, e as opções são as mesmas em todas.
  - **Fontes autorizadas da conta AWS:** a tabela é paginada no navegador (`useClientPage`, 25 por página, "Por página"
    10 a 100; a paginação aparece depois de 10 linhas). O link de uma conferência ou o "Ver na tabela" da visão geral
    (`#aws-autorizada-<id>`) abre a página da fonte antes de rolar até a linha, também com o endereço já trazendo o
    `#` (um link de fora) e com o mesmo link clicado de novo. A marca "Apontada pela conferência" passa a vir do
    estado da tela, e não do `:target` do CSS: o navegador só marca como alvo o que já estava na tela quando o endereço
    mudou, e a linha de outra página só aparece depois. Nas abas, a seção marca o começo do `id` das linhas que guarda
    (`data-anchor-prefix`), e a aba certa abre mesmo com a linha ainda fora da tela. A nota de como o tipo é coletado
    aparece na primeira linha do tipo em cada página.
- **Arquivos:** `apps/web/src/lib/use-client-page.ts`,
  `features/admin/{admin-api.ts,aws-ui.tsx,aws-account-tabs.tsx,aws-source-monitor.tsx}`,
  `features/cases/{case-exceptions-api.ts,cases-view.tsx}`, `features/detections/{url-state.ts,detection-list.tsx}`,
  `pages/detections-page.tsx`, `pages/admin/{tenants,users,cloud-accounts,protected-resources,exceptions}-page.tsx` e
  `pages/admin/scoped-exceptions-section.tsx`, com os testes.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança (só o tamanho pedido, dentro do teto
  que as rotas sempre aceitaram).
- **Testes:** `withPaging` e `por_pagina` na URL de Detecções (unidade); os cinco cadastros (o tamanho da URL vai à API,
  as opções vão até 100, a troca volta à primeira página, passar de página mantém o tamanho); as exceções amplas (página
  e tamanho na API, sem mexer na URL); Detecções sem e com os casos (alertas, incidentes, casos e grupos levam o
  tamanho); a tabela das fontes em páginas, o link da conferência que abre a página e marca a linha (sem abas), o "Ver
  na tabela" e o endereço com o `#` que abrem a aba e a página (com abas). Resultados: `tsc` e `eslint` sem erro;
  vitest do web com 56 arquivos e 898 testes passando; e2e no modo mock das telas tocadas (Detecções, casos, exceções
  dos casos, onboarding AWS, revisão de páginas, ataques web, exceção que resolve os abertos, remoção de conta): 187 de
  190 com 4 workers, e os 3 restantes (tempo estourado e um texto que aparecia em dobro durante a carga) passaram
  rodando sozinhos.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** no `dev:mock`, Cadastros › Usuários com "Por página" 50 (a URL ganha `por_pagina=50`); Detecções com
  "Por página" 50 e a troca para Incidentes (o tamanho fica); numa conta AWS com mais de 25 fontes lidas, o "Ver na
  tabela" de uma fonte da segunda página.
- **Riscos e pendências:** a paginação dos casos dentro de um grupo de vulnerabilidades (10 por grupo, aberta na linha)
  segue com o tamanho fixo: é uma lista dentro da linha, e não uma lista da tela. As listas de "Fora da leitura" da
  conta AWS (disponíveis para coletar e as outras) seguem como listas, sem quadro nem páginas: a caixa de marcar do
  "Autorizar selecionadas" atravessaria as páginas, e os grupos do CloudWatch Logs já têm a busca e o "Mostrar mais".
