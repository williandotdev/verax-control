# Layout "vidro", parte 3: acabamento do mapa de origens (07/12/2026)

- **Por quê:** fecho do pedido do responsável de 07/12/2026 (referência "Apple Glass"), depois da base
  (`2026-12-07-layout-vidro-base.md`) e das telas (`2026-12-07-layout-vidro-telas.md`).
- **O que mudou:** o período do mapa de origens (24 horas, 7 dias, 30 dias) e os filtros de "quem mandou as suspeitas"
  passaram para as abas em pílula do `packages/ui-theme/theme.css`. A pílula ativa também segue `aria-pressed='true'`,
  a marcação que esses grupos de botões alternados já usavam; o comportamento e os nomes acessíveis não mudaram.
- **Avisos à vista:** em Clientes e em Exceções, o efeito da ação volta para a linha visível, fora do "Como funciona"
  da parte 2: desativar um cliente bloqueia o acesso dos usuários dele (a desativação não pede confirmação), e uma
  exceção faz o alerta igual entrar como legítimo, sem pedir decisão.
- **Só visual e texto:** sem mudança de rota, API ou dado.
