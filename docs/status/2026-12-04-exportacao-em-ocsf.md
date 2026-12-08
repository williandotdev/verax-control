# Exportação em OCSF: achados e incidentes no formato aberto (04/12/2026)

- **O que mudou:** decisão do responsável (04/12/2026): o OCSF é vocabulário e formato de saída, não modelo de
  armazenamento (o banco não muda). Desenho em `docs/ARQUITETURA.md` ("Exportação em OCSF").
  - **Conversão pura** em `packages/shared/src/ocsf/`, na versão estável 1.10.0: o alerta vira Detection Finding (2004),
    a vulnerabilidade com CVE ou boletim vira Vulnerability Finding (2002) e o incidente vira Incident Finding (2005),
    com os obrigatórios e os recomendados que o achado tem (`severity_id`, `status_id`, `finding_info` com ATT&CK,
    `metadata.product`, `cloud.account`, `resources`, `observables`, evidência mínima e os horários).
  - **Tabela única** (`ocsf-enums.ts`): severidade, status do alerta e do incidente e desfecho da Verax nas enumerações do
    OCSF, com teste que confere cada número contra o esquema oficial.
  - **Rota** `GET /v1/export/ocsf?type=findings|incidents&from=&to=`: JSON Lines, paginada por cursor (`X-Next-Cursor`,
    `X-Total-Count`), leitura do cliente da sessão, dentro do histórico do plano, até 1.000 alertas ou 200 incidentes por
    página. Só colunas do achado: nunca o evento bruto, a evidência do ALB nem a mudança registrada.
  - **Painel:** "Exportar (OCSF)", discreto ao lado do "Exportar CSV" na tela Detecções, com o período da tela e até
    10.000 registros; a demonstração responde com o mesmo contrato.
  - **Esquema oficial nos testes:** recorte do JSON Schema do OCSF 1.10.0 (Apache-2.0, com `LICENSE`, `NOTICE` e a
    atribuição em `packages/shared/src/ocsf/schema/README.md`), gerado por `scripts/update-ocsf-schema.mjs`.
  - **Ajustes da revisão (07/12/2026):**
    - a exportação é o retrato do estado atual: `time` é sempre a última mudança (`updatedAt`) e Create fica só para o
      item que nunca mudou (`ocsfActivityOf`). O alerta reaberto (pela pessoa ou pelo sistema, quando a versão nova passa
      da exceção ampla) e o incidente reaberto saem como Update, com hora depois do Close já exportado. Antes saíam como
      Create com a hora da criação, e o SIEM que guarda o último estado pelo maior `time` ficava com o Close;
    - a vulnerabilidade sem CVE nem boletim (2004) sai com `is_alert` falso, como a 2002;
    - o incidente sem quem confirmou registrado (agrupamento automático de antes de 17/11/2026) sai sem veredito;
    - o nome de todo observável aponta um atributo do próprio registro: no incidente, as entidades vão em
      `unmapped.entities`; na 2002 e na chave sem usuário, em `unmapped` (o teste confere cada ponteiro);
    - a doc, a dica do botão e o comentário da rota avisam que cada exportação é o retrato do intervalo pela data do
      evento, e que a importação periódica precisa sobrepor as janelas.
- **Arquivos:** `packages/shared/src/ocsf/` (novo: `ocsf-convert.ts`, `ocsf-enums.ts`, `ocsf-export.ts`, `json-schema.ts`,
  `ocsf.test.ts` e `schema/`), `packages/shared/src/incidents.ts` (o título do incidente, agora compartilhado) e
  `index.ts`; `scripts/update-ocsf-schema.mjs` (novo); `apps/api/src/export/` (novo: módulo, controller, service, cursor
  e o teste dele), `apps/api/src/app.module.ts`, `apps/api/src/app.setup.ts` (os dois headers expostos no CORS),
  `apps/api/test/ocsf-export.test.ts` (novo); `apps/web/src/features/detections/ocsf-export.ts` e o teste (novos),
  `apps/web/src/lib/api-client.ts` (`getText`), `apps/web/src/pages/detections-page.tsx` e o teste,
  `apps/web/src/features/incidents/narrative.ts`, `apps/web/src/mocks/export-handlers.ts` (novo) e `handlers.ts`;
  `docs/ARQUITETURA.md`.
- **Testes:** `ocsf.test.ts` (31: tabela, a atividade do item que mudou, cada classe contra o esquema oficial, o
  alerta e o incidente reabertos, o ponteiro de cada observável, o incidente sem veredito, o validador recusa o que o
  esquema recusa, o link do painel, a consulta); `ocsf-cursor.test.ts` (2); `test/ocsf-export.test.ts` (9, banco real:
  alerta, vulnerabilidade e incidente, o alerta e o incidente reabertos, o incidente sem quem confirmou, paginação sem
  pular nem repetir os que já existiam, recusas, sessão e isolamento entre clientes); no painel,
  `ocsf-export.test.ts` (5) e dois casos novos em `detections-page.test.tsx`. O link do painel tira as barras do fim sem
  expressão regular (o CodeQL apontou a `/\/+$/` como polinomial).
- **Migration:** nenhuma. **Dependências novas:** nenhuma. **Infra/IAM:** nada.
- **Fica para depois:** a postura como Compliance Finding (2003), o Parquet para o Security Lake, os filtros da tela na
  exportação e um modo "alterados desde" (pelo `updatedAt`, com cursor próprio) para a importação periódica.
