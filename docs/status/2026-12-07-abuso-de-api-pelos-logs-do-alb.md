# Abuso de API pelos logs do ALB: 990408 a 990412 e a rota sensível ⚠️ altera o banco (migration) (07/12/2026)

- **Por quê:** os limites por endereço do motor do ALB não pegam o abuso de API que se espalha: um IP por requisição,
  ritmo lento ao longo de horas, cliente de script com credencial válida, leitura em série de identificadores e as rotas
  de dinheiro e de gestão.
- **O que mudou:** cinco regras novas no motor do ALB (`apps/api/src/weblogs/`). Todas somam todos os endereços (a chave
  é a rota ou o balanceador, nunca o IP nem o SNI) e comparam com o normal da própria rota. Desenho em
  `docs/ARQUITETURA.md` ("Abuso de API pelos logs do ALB").
  - **990408** força bruta lenta numa rota de login: 1 h, 6 h e 24 h contra a mesma hora dos 7 dias anteriores, sem as
    falhas dos clientes que a 990405 de fato apontou (CDN, NAT, multiplicador e razão abaixo de 70% continuam na soma), e
    só com a taxa de falha a 2× a normal (ou 50%): o pico de acesso com a mesma taxa não alerta. Evidência agrupada por
    /24 e /48 (a "fase 2" prevista no código). Cenário SC-0002, T1110.
  - **990409** cliente de script (curl, Python e httpx, Go, Node e undici, OkHttp...) sem histórico na rota com 2xx numa
    rota que recusa anônimo (401 ou 403 da aplicação; o 403 do WAF não conta). 3 em 15 min; abaixo disso, nível 5.
    SC-0029 (novo), T1078 e T1119.
  - **990410** rotas administrativas e de dinheiro novas no balanceador (admin, sidekiq, payouts, withdraw, estorno...)
    que a aplicação responde com 2xx, 401 ou 403 em vez de 404; a linha barrada pelo WAF, a sem alvo e o 2xx que parece a
    página de qualquer caminho não contam; 5 em 24 h no nível 5. SC-0015, T1595.003.
  - **990411** enumeração distribuída: muitos identificadores distintos com 2xx na mesma rota acima do pico normal dela,
    de 10 endereços ou mais (ou 200 identificadores com menos), sem teto por endereço. SC-0029, T1119.
  - **990412** rota declarada `sensitive` (tipo novo: saldo, saque, conciliação, estorno, relatórios), casada pelo caminho
    em qualquer SNI, com família de automação ou país sem histórico, ou volume acima do normal. SC-0029, T1213.
  - **Linha de base por rota** (`api-history.ts`) no estado do motor (`WebEngineState`), sem endereço, host, User-Agent
    em texto ou caminho fora do mascarado; recusada inteira quando foge do formato. No teto, chave nova não tira chave
    com história nem declarada (nota do motor `api_baseline_full`). O objeto atrasado não a ensina. A 990407 passa a usar
    o normal por rota dela.
  - **Memória:** um quarto do orçamento de hash fica para os conjuntos pequenos (a rota movimentada não cega a enumeração
    numa rota quieta); o corte vira a nota do motor `api_truncated`.
  - **Falso positivo:** nenhuma alerta antes de 7 dias de história (só a observação, em qualquer modo); a fonte confiável
    fica fora da contagem por rota; a família de script atendida em 3 rotas que recusam anônimo (o aplicativo móvel) não
    é nova numa rota a mais; a 990411 ignora o público que pede os mesmos identificadores.
  - **Painel:** o tipo `sensitive` na lista de rotas, os textos das regras, das notas novas da evidência (`above_baseline`,
    `new_agent`, `new_country`, `write_success`, `protected_route`) e das notas do motor (`api_truncated`,
    `api_baseline_full`) e, nas fontes confiáveis, as regras que nem contam o tráfego delas.
  - **Revisão do PR:** as correções de gravidade alta e média (SNI fora da chave, tetos da linha de base, 990405 de fato,
    taxa de falha, status do alvo e catch-all, 990411 sem teto por endereço, orçamento de hash, ritmo lento) e duas das
    baixas (objeto atrasado e o texto sem referência a caso real). A da fonte confiável sem contador ficou como ponto
    aberto na ARQUITETURA.
- **Arquivos:** `apps/api/src/weblogs/` (novos: `api-watch.ts`, `api-history.ts`, `api-rules.ts`, `api-rules.test.ts`;
  alterados: `engine.ts`, `rules.ts`, `tally.ts`, `limits.ts`, `evidence.ts`, `draft.ts`, `routes.ts`, `user-agent.ts`,
  `trusted-sources.ts`, `collect/engine-state.ts`, `collect/web-logs-job.ts`, `collect/source-reader.ts` e os testes
  `hostile.test.ts`, `engine.test.ts`, `collect/collect.test.ts`), `apps/api/test/detection-coverage/repository-rules.ts`,
  `apps/api/test/aws-onboarding-migration.test.ts`, a migration; `packages/shared/src/web-logs.ts`;
  `apps/web/src/features/web-attacks/` (`routes-panel.tsx`, `trusted-panel.tsx`, `evidence-labels.ts`,
  `web-logs-labels.ts` e testes); `detections/catalog/SC-0002.json`, `SC-0015.json`, `SC-0029.json` (novo);
  `docs/ARQUITETURA.md`, `docs/retencao-de-dados.md`, `docs/runbooks/ataques-web.md`.
- **Dependências novas:** nenhuma. **Migration:** `20261209180000_web_route_sensitive`, só troca o CHECK de
  `WebRoute.kind` pelo mesmo, com `sensitive` a mais, numa transação; entra na lista `NOT_ADDITIVE` do
  `aws-onboarding-migration.test.ts` com o teste dela. **Revisar linha a linha antes do merge.** **Infra e IAM:** nada.
- **Testes:** `src/weblogs` inteiro (15 arquivos, 850 testes, com os de cada regra: positivos, negativos, aprendizado,
  fonte confiável, multiplicador, NAT, CDN, pico de acesso, aplicativo móvel, arquivo estático, WAF, catch-all, ritmo
  lento, objeto atrasado, e os hostis: rotas, identificadores e SNIs inventados aos milhares, linha de base no teto, rota
  movimentada contra rota quieta, texto do atacante, troca de User-Agent, estado guardado fora do formato);
  `test/detection-coverage` (catálogo e MITRE); os de integração do ALB (`test/web-logs*`, `alb-findings`,
  `finding-evidence`, `aws-onboarding-migration`...); `features/web-attacks` do painel (56); typecheck da API e do painel.
  Custo medido no `bench-weblogs` (ARQUITETURA). A suíte inteira da API e o e2e rodam no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** num nó com logs do ALB ligados, declarar uma rota `sensitive` no painel (Ataques web, Rotas) e
  conferir que ela aparece com o tipo novo; depois de 7 dias de história, conferir na tela de detecções que as regras
  990408 a 990412 só observam ou alertam conforme o modo, e que as notas `api_truncated` e `api_baseline_full` aparecem
  com texto no painel quando o motor as emite.
- **Riscos e pendências:** sem JA4, cabeçalho e usuário no log do ALB (a conta usada e o JA4 que une os IPs ficam para o
  log do WAF e da aplicação); identificador na query não é lido; um endereço que enche o conjunto de identificadores de
  um slot antes da leitura espalhada deixa a 990411 cega naquele slot; rota administrativa fora do dicionário só
  declarada; o que o motor de atraso lê não entra na 990408 nem no volume da 990412; num site sem 404 o 2xx não prova
  rota administrativa; a fonte confiável cala as regras por rota sem contador à vista.
