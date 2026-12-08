# Detecções: caso, alerta e incidente abrem numa janela modal, com o radar por trás (04/12/2026)

- **Por quê:** pedido do responsável em 04/12/2026: "quando clico em um caso ou um alerta ele abre no espaço do radar,
  vamos mudar isso para um modal".
- **O que mudou** (`features/detections/detail-modal.tsx`, no lugar de `detail-panel.tsx`): o detalhe abre numa janela
  modal grande em toda largura (no celular, a tela inteira), por cima do radar, da situação, da lista e da análise, que
  ficam no lugar. Foco no título ao abrir e preso na janela; Esc ou o X fecham (um clique no fundo não fecha, para não
  perder o comentário ou o porquê ainda não enviados); o foco volta ao item da lista ou ao ponto do radar. O mesmo
  conteúdo e as mesmas ações (decisão, triagem, Bloquear IP, exceção, comentários, incidente, "Voltar ao caso"); as
  janelas que nascem dele abrem por cima. O link direto continua (`?alerta=`, `?caso=`, `?incidente=`); fechar tira o
  parâmetro, e o ponto do radar não tira mais a análise aberta. Com o item na página da lista que está na tela (aberto
  da lista, do radar ou de um link), "Anterior" e "Próximo" passam ao vizinho sem fechar (`detail-neighbors.ts`). O
  item decidido que sai da lista relida (a fila "a validar", os casos pendentes) guarda o lugar: o rodapé diz "Fora da
  lista" e "Próximo" leva ao seguinte, para triar em sequência. O tour ("Detalhe do incidente" e "Validar o alerta")
  fala da janela.
- **Arquivos:** `apps/web/src/features/detections/detail-modal.tsx`, `detail-neighbors.ts` e o teste (novos),
  `pages/detections-page.tsx`, `features/cases/cases-view.tsx` (a ordem dos casos), `features/detections/situation-strip.tsx`
  (o link do radar), `features/tour/steps.ts`, comentários em `case-detail.tsx`, `finding-detail.tsx`,
  `incident-detail.tsx` e `detection-list.tsx`; os testes Vitest das telas de Detecções e dos casos e os e2e mock
  (`deteccoes`, `casos`, `casos-torre`, `radar`, `origens`, `history`, `tour` e `bloqueio-aprovacao`, onde a confirmação
  do "Bloquear IP" se acha pelo nome, porque o detalhe também é um diálogo); `docs/ARQUITETURA.md`.
- **Testes:** `typecheck` do painel; no CI, o Vitest do painel inteiro (99 arquivos, 1386 testes) e o e2e mock (367
  passaram no `0581c42c`). Depois da revisão (07/12/2026): `detail-neighbors.test.ts` (o item que sai da lista relida e
  a memória da posição) e um teste da tela (decidir "Ainda não sei" na fila "a validar" e seguir com "Próximo").
- **Dependências novas:** nenhuma. **Infra, IAM e API:** nada.
- **Fica para depois:** "Anterior" e "Próximo" param na ponta da página (não viram a página) e não existem na lista
  agrupada das vulnerabilidades nem no alerta aberto de dentro do caso.
