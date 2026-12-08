# Layout "vidro", parte 2: as telas no estilo novo e menos texto à vista (07/12/2026)

- **Por quê:** continuação do pedido do responsável de 07/12/2026 (referência "Apple Glass"): depois da base
  (`2026-12-07-layout-vidro-base.md`), o passe de arranjo e de texto das telas do painel e do console.
- **O que mudou:**
  - Abas em pílula (`pill-tabs` e `pill-tab` no `packages/ui-theme/theme.css`), as mesmas no painel (Fontes, conta AWS,
    agentes, inventário) e no menu do console. A aba ativa é a pílula da ação principal, marcada pelo próprio estado da
    aba (`data-state`, `aria-current` ou `aria-selected`).
  - Cartões, faixas, painéis e modais em vidro com cantos de 22 px; campos e blocos menores com 14 px; seletores em
    pílula. A postura ganhou um anel fino de progresso ao lado da nota, e a nota ficou grande e fina.
  - Menos texto à vista: as explicações longas das telas de administração (contas cloud, exceções, plano, lista de
    proteção, clientes), do inventário, da auditoria, dos bloqueios do WAF, do mapa de origens ("Como ler o mapa") e do
    console (frota, textos legais, simulador, clientes, novo cliente, modelos de custo e tabelas de preço) passaram para
    o "Como funciona" fechado. Nenhuma confirmação de ação perigosa, texto legal, erro, nome acessível ou aviso de
    segurança saiu.
- **Fora daqui:** `detections-page.tsx`, `detection-rules-page.tsx` e `features/findings` têm trabalho em paralelo de
  outros agentes e não foram tocados; as abas "Lista/Resumo/…" da tela de detecções seguem como estão.
- **Só visual e texto:** sem mudança de rota, API ou dado.
