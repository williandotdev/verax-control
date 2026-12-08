# Detecções com menos texto; Riscos e Correções fora do menu (08/12/2026)

- **Por quê:** pedidos do responsável sobre a tela Detecções e o menu:
  - tirar o resumo em texto ao lado do radar ("N detecções nas últimas 24 horas: ..." e "N alertas em M casos de
    detecção. Os outros ...");
  - tirar o "Como ler o radar";
  - tirar a manchete da "Situação agora" ("27 casos e 242 casos de vulnerabilidade ... para validar", com a linha da
    coleta embaixo);
  - tirar a lista "Principais origens" ao lado do mapa, porque o "Ver em tabela" logo abaixo já traz todos os países;
  - ocultar por ora as telas Riscos e Correções.
- **O que mudou:**
  - radar: sem as duas frases de resumo. Ficam a frase de quando não há nenhuma detecção e, quando o radar não desenha
    todos os casos, o aviso "O radar mostra os N mais graves de M casos. Ver todos os casos". O total, a divisão por
    origem e a escala continuam no nome acessível do radar. Sem o "Como ler o radar": os anéis já têm rótulo no desenho;
  - "Situação agora": sem a manchete à vista. A frase completa da situação fica só para o leitor de tela (`sr-only`,
    com o mesmo `role="status"`); à vista, os botões da coleta e da postura e o radar. A função `situationHeadline` saiu;
  - mapa de origens: sem a lista "Principais origens" e sem a coluna dela; o mapa ocupa a largura toda, e a linha "Fora
    do mapa" vai para baixo dele. O número de suspeitas da tabela continua abrindo "Quem mandou as suspeitas" (ganhou
    `data-suspects`, como o da lista tinha);
  - menu: Riscos e Correções com `menu: false`. As rotas continuam (os links do relatório executivo e dos alertas
    abrem as telas). Para voltar, é tirar o `menu: false` dos dois em `layout/navigation.ts`.
- **Arquivos:**
  - `apps/web/src/components/security/detection-radar.tsx` e o teste;
  - `apps/web/src/components/security/world-map.tsx`, `world-map-model.ts`, `world-map-data.ts` e o teste;
  - `apps/web/src/features/detections/situation-strip.tsx`, `tower-reason.ts` e o teste;
  - `apps/web/src/layout/navigation.ts`, `layout.test.tsx`;
  - `apps/web/src/pages/detections-page.test.tsx`, `detections-cases-tower.test.tsx`;
  - `apps/web/e2e/origens.mock.spec.ts`, `alb-relatorios.mock.spec.ts`, `world-map.catalog.spec.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança.
- **Testes:** localmente, os do radar, do mapa, da situação, das páginas de Detecções, do menu e das telas de Riscos e
  Correções (todos passando); os e2e rodam no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança n/a (só tela).
