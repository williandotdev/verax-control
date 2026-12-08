# Log do WAF de passagem: consultas agregadas na conta do cliente (04/12/2026)

- **O que mudou:** o grupo `aws-waf-logs-*` do CloudWatch Logs autorizado passa a ser lido pela tarefa nova `waf-insights`
  do worker, com consultas agregadas do CloudWatch Logs Insights (`StartQuery`/`GetQueryResults`) na conta do cliente: só
  agregados saem de lá (contagens por JA4, rota mascarada, família de User-Agent, ação e regra gerenciada) e poucas amostras
  mascaradas. Nenhuma linha do log é copiada (regra do responsável de 04/12/2026), e o Wazuh deixa de ler esses grupos.
  Desenho em `docs/ARQUITETURA.md` ("Log do WAF de passagem").
  - **Regras novas** (faixa 990700 a 990709, cada uma num cenário do catálogo): 990700 cliente de script com requisições
    liberadas em rota da aplicação; 990701 sondagem de caminho sensível ou de administração liberada; 990702 a mesma JA4
    espalhada em muitos endereços ou User-Agents; 990703 JA4 nova para o cliente em rota de autenticação ou sensível; 990704
    enumeração de identificadores numa rota; 990705 regra gerenciada em contagem que deixou passar. E a 990603: a lista
    `ja4` de IOCs (antes sem consumidor) vale nas regras `ioc_match`, no log do WAF.
  - **Linha de base:** o tipo `waf_ja4` (resumo da impressão, aprendizado de 7 dias) diz a JA4 nova e a estabelecida. A
    estabelecida nunca cala o script de programa nem a ferramenta (só a biblioteca de app móvel na 990700 e o navegador na
    administração), e a impressão que gerou achado de ator na janela não é aprendida.
  - **Medidor:** o volume varrido fica à parte, como "analisado" (`AnalyzedUsageDay`), fora do `IngestUsage` e do
    `IngestUsageDay`; `GET /v1/plan/analyzed` e o quadro "Analisado de passagem" em "Plano e uso", com a estimativa do custo.
  - **Custo na conta do cliente:** US$ 0,005 por GB varrido, duas consultas por janela de 5 min (uns US$ 0,20 por dia com
    20 GB/dia de log), teto de 400 GB varridos por fonte e dia (uns US$ 2, cabe o pico de 168 GB/dia de log), depois do
    qual as janelas são puladas e a fonte fica com `waf_scan_budget`.
  - **Permissão:** sem `logs:StartQuery` no papel (vem com a leitura da conta toda, outra fatia), a fonte fica
    `permission_error` com a ação negada, com recuo de 15 min a 6 h.
  - **Evidência:** versão 2 do `FindingEvidence` (`findingWafEvidenceSchema`), mostrada no detalhe do alerta no lugar do
    evento bruto.
  - **Revisão (07/12/2026):** o rótulo ruidoso do conjunto básico com a grafia da AWS (`NoUserAgent_Header`) e fora da
    consulta, que lê o rótulo de ataque antes do de reputação; a escolha das fontes só entre as que estão na hora (o grupo
    em recuo não ocupa a vaga); o volume da janela paga grava logo depois das consultas, a falha das detecções recua o
    cursor (`detect_failed`), as listas de IOCs são lidas antes (`ioc_lists_failed`) e o cancelamento pede `StopQuery`; a
    990704 da multidão só de JA4 nova depois do aprendizado ou de script; a 990702 conta os User-Agents pelas requisições;
    o identificador contado cobre ObjectId e ULID, com a máscara da rota na ordem certa; o teto de linhas é o da AWS
    (10.000), e a janela truncada conta no relatório e na fonte (`waf_rows_capped`).
  - **Junção com a `main` (07/12/2026):** no modelo do leitor de passagem (a conta inteira, #265), a categoria `waf`
    entra em `AWS_PASSTHROUGH_LOG_GROUP_CATEGORIES`: o grupo do WAF é do worker (`awsSourceCollector`), entra na leitura
    por padrão e no teto dos de passagem, e nunca fica fora como `no_passthrough_reader`. O `collected` do
    `wazuh-sources.ts` e a busca da lista continuam tirando o grupo `aws-waf-logs-*` do Wazuh pelo nome (também o
    gravado antes das categorias), e a tarefa `waf-insights` assume a saúde dele, sem migration de dado. O inventário
    das regras agora mora em `apps/api/src/detection-coverage/inventory/repository-rules.ts` (com a 990603 e as 990700
    a 990705), e a migration `20261209150000_waf_insights` entra nas exceções do teste de migrations (`NOT_ADDITIVE`),
    com o teste próprio de que só troca o CHECK da linha de base pelo mesmo, com o `waf_ja4`. Testes ajustados:
    `wazuh-sources.test.ts` (o grupo do WAF fora da lista e da saúde do Wazuh com qualquer lista de categorias),
    `packages/shared/src/aws-onboarding.test.ts`, `test/aws-onboarding.test.ts` e `test/aws-discovery.test.ts`. Os
    cenários novos deste PR passaram de SC-0029 a SC-0032 para SC-0034 a SC-0037: os números anteriores ficaram com os
    do #285 (as regras de CloudTrail do consenso de mercado) e o SC-0033 com o do #278 (abuso de API pelo log do ALB).
- **Arquivos:** `apps/api/src/waf-insights/` (novo: consultas, cliente com trava, linhas, regras, detecções, evidência,
  achado, linha de base, volume analisado, tarefa e testes), `apps/api/src/worker.ts`, `apps/api/src/aws/wazuh-sources.ts`,
  `apps/api/src/alerts/` (`finding-draft.ts`, `finding-evidence.ts`, `severity-adjust.ts`), `apps/api/src/baseline/`,
  `apps/api/src/detection-rules/` (`compile.ts`, `tenant-rules.ts`, `detection-rules.service.ts`), `apps/api/src/cases/`
  (`case-key.ts`, `case-titles.ts`), `apps/api/src/findings/findings.service.ts`, `apps/api/src/plan/`,
  `apps/api/src/common/prisma/tenant-scope.ts`, `prisma/schema.prisma` e a migration; `packages/shared/src/waf-insights.ts`
  (novo), `finding-evidence.ts`, `detection-rules.ts`, `index.ts`; `apps/web/src/features/findings/` (`finding-evidence.tsx`,
  `waf-evidence-labels.ts` novo, `finding-detail.tsx`), `apps/web/src/features/plan/plan-api.ts`,
  `apps/web/src/pages/admin/plan-page.tsx`, `apps/web/src/pages/admin/detection-rules-page.tsx` e os mocks;
  `detections/catalog/` (SC-0034 a SC-0037 novos, SC-0028); `apps/api/test/waf-insights.test.ts` (novo) e
  `test/detection-coverage/repository-rules.ts`; `docs/ARQUITETURA.md`.
- **Migration:** `20261209150000_waf_insights`, só acrescenta (a tabela `AnalyzedUsageDay` e o tipo `waf_ja4` no CHECK).
  **Dependências novas:** nenhuma (o `@aws-sdk/client-cloudwatch-logs` já estava). **Infra e IAM:** nenhuma mudança aqui.
- **Fica para depois:** a leitura de passagem do WAF que grava no S3 (o tipo `waf`, ainda pelo Wazuh), os logs das APIs
  (17 a 34 GB/dia no cliente piloto) pelo mesmo caminho, e o teste com a conta de homologação (as consultas só rodaram
  contra a AWS simulada).
