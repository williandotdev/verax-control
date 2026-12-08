# Mapa de origens: quem mandou as suspeitas, por endereço (04/12/2026)

- **O que mudou:** pedido do responsável ("tem um monte de suspeitas, mas preciso ver quais são, e triar"). Desenho em
  `docs/ARQUITETURA.md` ("Mapa de origens", "Quem mandou as suspeitas").
  - **A lista por origem:** clicar num país (o ponto, ou Enter nele), no número de suspeitas da lista ao lado ou no da tabela
    abre, embaixo do mapa, cada origem (o IPv4, a rede /24 agrupada ou o /64 do IPv6) com o motivo (sondagem, ferramenta,
    falha de login), as contagens, o que o WAF barrou, a primeira e a última vez e as rotas mais tocadas, mascaradas; e as
    ações: ver os alertas do endereço, "Bloquear IP" pelo alerta mais recente (as travas e a aprovação de sempre) e "Marcar
    como esperado" (uma fonte confiável). Rota nova `GET /v1/web-logs/traffic/origins`, com `findings:read`.
  - **Só o agregado:** tabela nova `WebSuspectOrigin`, por hora, país e origem, só as 20 maiores por ataques e as 20 maiores
    por falhas de login de cada país em cada hora (a tarefa `web-logs` corta de hora em hora; os tetos da memória e do objeto
    também olham os dois motivos, para quem só sondou não sumir atrás de quem só errou a senha), 35 dias. Nenhuma linha de
    log, query string, User-Agent ou host.
  - **Falha de login à parte:** `flagged` passa a ser só ataque (sonda ou ferramenta); a falha de login vai para
    `loginFailures` (coluna nova no tráfego por país). Cada linha conta num motivo só: a falha de login com ferramenta é
    ataque. O que já estava gravado continua com ela dentro de `flagged` até sair. O volume acima do normal da 990405 e da
    990407 soma as duas, e não muda (a linha que é as duas coisas conta 1, e não 2).
  - **A lista abre no ataque** quando o país tem suspeitas; "Bloquear IP" sai do alerta mais recente **dos logs do
    balanceador** (o do CloudTrail com o mesmo IP só conta); "Marcar como esperado" diz tudo o que cala e, no agrupado, que
    vale para a rede inteira.
  - **Bloqueadas pelo WAF:** a prioridade `-1` do `matched_rule_priority` (documentada pela AWS) derrubava a linha para
    ambígua, sem o bloqueio. É a explicação mais provável do país com tudo barrado e zero bloqueadas no cliente piloto, mas
    não foi conferida no log dele; o resto do caminho até a tela soma certo. A conferir no piloto pelo contador de linhas
    ambíguas da tarefa `web-logs`. Se continuar zero: o 403 de uma regra do listener com resposta fixa não é o WAF, nem a
    regra do WAF em contagem; ou as linhas são ambíguas por uma aspa ou barra invertida no User-Agent (o payload de injeção
    que o WAF barra). A linha ambígua continua sem bloqueio, mas a lista conta essas linhas à parte e diz "sem como saber"
    em vez de "nenhuma barrada".
- **Migration:** `20261209100000_web_suspect_origins` (só acrescenta: a tabela nova e `loginFailures` com padrão 0; a imagem
  anterior do nó continua funcionando no esquema novo).
- **Arquivos:** `apps/api/src/weblogs/origins.ts`, `store/suspect-origin-store.ts` e `map/origins-view.ts` (novos),
  `traffic.ts`, `tally.ts`, `alb/alb-line.ts`, `store/web-traffic-store.ts`, `store/web-object-ledger.ts`,
  `collect/source-reader.ts`, `collect/web-logs-job.ts`, `map/web-traffic.service.ts` e `.controller.ts`,
  `apps/api/src/retention/retention-job.ts`, `apps/api/src/baseline/volume-baseline.ts`, `common/prisma/tenant-scope.ts`,
  `prisma/schema.prisma`; `packages/shared/src/web-traffic.ts`; `apps/web/src/features/detections/suspect-origins.tsx`
  e `suspect-origins-text.ts` (novos), `origin-band.tsx`, `origin-traffic.ts`, `components/security/world-map*.ts*`, os mocks da demonstração; testes
  novos e atualizados (API, web e e2e do mock).
- **Dependências novas:** nenhuma.
- **Fica para depois:** a origem lida sem a lista das CDNs (`unverified`) não entra na lista (o país dela não diz nada); o
  alerta do /64 do IPv6 é procurado pelo começo do endereço, sem contagem; "Bloquear IP" sem alerta do endereço não existe
  (o bloqueio continua saindo de um alerta).
