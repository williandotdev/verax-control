# Relatórios padrão do balanceador por endereço IP, com a análise de cada um (08/12/2026)

- **Por quê:** o responsável pediu "relatórios padrões do Load Balance como principais IPs que fazem requisições" e a
  análise de cada IP "a fim de identificar possíveis requisições fora do padrão".
- **O que mudou:**
  - Tabela nova `WebAddressHour` (migration `20261208041629_web_address_hours`, só acrescenta): todo o tráfego de cada ALB por
    endereço (IPv4 ou /64) e hora, só o agregado; CDN e proxy numa linha só; por hora, os 100 maiores por requisições e os
    50 maiores por suspeita; 35 dias. Contada no motor (`weblogs/addresses.ts`), somada na transação do objeto, cortada pela
    tarefa `web-logs` e apagada pelo expurgo diário.
  - Análise pura de cada endereço (`packages/shared/src/web-addresses.ts`): nota de 0 a 10, motivos curtos em português e
    limites conservadores em `WEB_ADDRESS_LIMITS` (detalhes em `docs/ARQUITETURA.md`, "Relatórios padrão do balanceador").
  - Rotas `GET /v1/web-logs/addresses`, `/addresses/detail` e `/report` (`findings:read`), e
    `WebAddressReportService.periodSummary` para o relatório executivo.
  - Painel: aba **Balanceador** na tela Detecções (principais IPs com "Fora do padrão", CDN ou proxy, status no tempo,
    rotas, erros 5xx por rota, user agents e atalho para o mapa, tudo com CSV) e o detalhe do endereço, que abre também do
    mapa de origens e do alerta do ALB, com "Bloquear no WAF" e "Marcar como fonte confiável".
  - Modo de demonstração: um balanceador com uns 30 endereços de faixas de documentação (varredura, rajada, senha, bot de
    hospedagem, CDN e health check confiável).
- **Histórico:** sem releitura do S3; os dados começam na instalação da versão (a resposta traz `since`).
- **Retenção:** `docs/retencao-de-dados.md` (o IP é dado pessoal: finalidade e prazo).
- **Testes:** `packages/shared/src/web-addresses.test.ts`, `apps/api/src/weblogs/addresses.test.ts`,
  `apps/api/test/web-addresses.test.ts` (banco, no CI), `apps/web/src/features/alb-reports/*.test.ts*` e
  `apps/web/e2e/alb-relatorios.mock.spec.ts`.
- **Variável de ambiente:** nenhuma; ligado por padrão onde os ataques web estão ligados.
