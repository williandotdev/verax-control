# Balões de várias linhas com o canto dos campos, não o da pílula (08/12/2026)

- **Por quê:** no mapa-múndi, o balão de um país ("Brasil": requisições, bloqueadas pelo WAF, suspeitas...) tinha os
  números encostados na borda e cortados pela curva do fundo. Na passada do layout em vidro, os balões de várias linhas
  ganharam `rounded-full`, o canto da pílula: numa caixa alta, o raio vira metade da altura e come os cantos do conteúdo.
- **O que mudou:**
  - os quatro balões de várias linhas usam `rounded-field` (14 px, o canto dos blocos internos do tema), com `px-3 py-2`:
    o do mapa-múndi, o do radar de detecções, o do gráfico de aranha e o do gráfico de linhas;
  - o do mapa passa de `max-w-60` para `max-w-72`, para "3.197.061 (89%)" e os 15 min com suspeitas caberem sem quebrar;
  - o balão das minibarras, de uma linha só, segue pílula;
  - o comentário do `glass` no tema diz qual canto vai em cada caso.
- **Arquivos:**
  - `apps/web/src/components/security/world-map.tsx`;
  - `apps/web/src/components/security/detection-radar.tsx`;
  - `apps/web/src/components/charts/spider-chart.tsx`;
  - `apps/web/src/components/charts/line-chart.tsx`;
  - `packages/ui-theme/theme.css` (só o comentário).
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança.
- **Testes:** os do mapa, do radar e dos gráficos rodaram localmente (123 de 123).
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança n/a (só classes de estilo).
