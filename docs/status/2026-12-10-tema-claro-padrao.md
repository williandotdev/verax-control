# Tema claro como padrão na abertura (10/12/2026)

- **Por quê:** o responsável quer que o painel e o console abram no tema claro. Antes, sem escolha guardada, os dois
  seguiam o sistema operacional e abriam no escuro em computador no modo escuro.
- **O que mudou:**
  - **Sem escolha guardada:** o painel e o console abrem no claro. Vale o `theme-init.js`, antes da primeira pintura, e
    o `useTheme`.
  - **"Sistema":** continua como opção. Agora fica guardado como escolha (`system` no `localStorage`), como "Claro" e
    "Escuro", e só nesse caso o tema segue o do sistema operacional.
  - **Quem já tinha escolhido claro ou escuro:** fica como estava.
  - **Quem estava em "Sistema" sem nunca ter escolhido:** passa a abrir no claro.
- **Arquivos:** `apps/web/public/theme-init.js`, `apps/web/src/design/theme.ts`, `apps/console/public/theme-init.js`,
  `apps/console/src/lib/theme.ts` e os testes `apps/web/src/design/design.test.tsx` e `apps/console/src/lib/theme.test.ts`
  (novo).
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** os do tema no painel (padrão claro com o sistema no escuro, a escolha manual guardada, "Sistema" guardado
  e seguindo o sistema) e no console (padrão claro, a escolha guardada de volta, valor desconhecido vale como claro).
- **Compatibilidade:** só o navegador; nada muda na API nem no nó. O painel novo chega aos clientes na próxima
  publicação do painel, e o console no deploy do plano de controle.
