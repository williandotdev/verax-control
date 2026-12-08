# Layout "vidro", parte 1: a base visual num lugar só, para o painel e o console (07/12/2026)

- **Por quê:** pedido do responsável de 07/12/2026, com uma referência de dashboard no estilo "Apple Glass" (vidro
  fosco): ícones, espaçamento e fonte limpos, menos texto redundante, e "toda atualização de layout aplica em todos os
  dashes". Esta é a base; as telas, área por área, vêm nos PRs seguintes.
- **O que mudou:**
  - Pacote novo `packages/ui-theme` (`@verax/ui-theme`) com o `theme.css`: tokens de cor (fundo, tinta, severidade,
    mapa), raios, sombras, vidro, fonte e escala tipográfica (`text-display`, `text-metric`, `text-page`), o fundo
    controlado e as utilidades `glass`, `matte` e `overlay`. Os `index.css` do painel e do console só importam o pacote
    depois do Tailwind; o comentário "Mudou lá, muda aqui" do console saiu.
  - Base monocromática: fundo cinza-claro suave (grafite no escuro), cartões de vidro translúcido, grafite fosco para
    destaque (o trilho do menu e o cabeçalho do console), ação principal preta (clara no escuro), cantos de 22 px. A
    severidade continua com as cores validadas e sempre com ícone e rótulo.
  - Fonte Inter Variable (`@fontsource-variable/inter` 5.3.0, OFL-1.1, com os acentos do português) empacotada no build:
    a CSP continua `font-src 'self'`.
  - Painel: o menu lateral virou um trilho flutuante em grafite, só com os ícones por padrão (abre com os nomes pelo
    botão, e a escolha fica lembrada); cabeçalho e barra do celular em vidro; abas de "Fontes" em pílula; botões em
    pílula; campos, tabelas, janelas, gavetas, avisos, estados vazios e de erro com os cantos novos; números do "Pulso"
    grandes e finos; títulos de página na escala nova; telas de entrada no fundo claro com o cartão de vidro.
  - Console: cabeçalho em grafite fosco, menu numa barra de abas em pílula, cartões e entrada em vidro.
- **Contraste calculável:** o fundo é uma cor sólida (o pior caso) com um degradê só decorativo numa camada fixa por
  cima, sempre mais claro (no escuro, mais escuro) que ela; o vidro dos cartões não tem desfoque e fica entre o fundo e
  o branco. As contas estão no topo do `theme.css` e no teste `packages/ui-theme/src/contrast.test.ts`, que lê o
  arquivo: texto >= 4,5:1 em todas as superfícies dos dois temas e do grafite, severidade >= 3:1 no escuro e no
  grafite, fundo controlado e mapa de origens. Com `prefers-reduced-transparency` ou `prefers-contrast: more`, o vidro
  vira a superfície sólida equivalente; com menos movimento pedido, as animações param como antes.
- **Desempenho:** desfoque só no fundo das janelas e gavetas abertas (uma camada, enquanto aberta); os cartões não usam
  `backdrop-filter`.
- **Guarda:** `packages/ui-theme/src/guard.test.ts` quebra o CI se o painel ou o console voltarem a definir token, tema,
  variante de tema ou fonte por conta própria, ou deixarem de importar a base.
- **Arquivos:** `packages/ui-theme/*`, `apps/web/src/index.css`, `apps/console/src/index.css`, os `package.json` dos
  dois apps, `pnpm-lock.yaml`, `apps/control-plane/Dockerfile` e `.dockerignore` (a imagem do console copia o pacote),
  os componentes de base (`components/ui`, `components/states.tsx`, `components/data-table.tsx`,
  `components/charts/stat-tile.tsx`, `theme-toggle.tsx`), o layout (`layout/*`, `features/auth/auth-shell.tsx`,
  `apps/console/src/components/layout.tsx`, `apps/console/src/features/auth/auth-frame.tsx`) e os títulos de página.
- **Dependências novas:** `@fontsource-variable/inter` 5.3.0 (publicada em 19/07/2026, fora da quarentena), pedida
  pelo responsável para a fonte ir junto no build.
- **Testes:** `@verax/ui-theme` (18), `@verax/web` (102 arquivos, 1422 testes) e `@verax/console` passando; o teste do
  menu recolhido foi atualizado para o padrão novo (o trilho de ícones). E2e do modo mock com axe nos dois temas
  (`pages`, `layout`, `world-map.catalog`, `casos-torre`, `mitre-radar`, `catalog`) rodados localmente.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependência pedida pelo responsável ·
  regras de segurança ✔
- **Teste manual:** abrir o painel e o console nos dois temas, em 1280 e 360 px.
- **Riscos e pendências:** os filtros de caminho dos workflows (`.github`, fora do escopo) não olham
  `packages/ui-theme/**`: um PR que mude só o pacote não dispara a imagem do console nem a demonstração sozinho.
