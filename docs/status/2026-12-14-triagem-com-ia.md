# Triagem com IA nos casos (14/12/2026)

- **Por quê:** o responsável pediu a IA ajudando a triar fora de um caso só: ler todos os casos ativos, ligar um ao outro
  e sugerir o que fazer ("faça isso e isso e encerre os casos x, y, z").
- **O que mudou:** a tela Casos ganhou a barra "Triagem com IA". "Analisar casos ativos" manda a IA ler até 150 casos
  ativos e 30 incidentes abertos; ela responde com a leitura da fila, os casos que parecem o mesmo fato e o que fazer, e
  com cartões de ação (encerrar, pôr em análise, abrir incidente, anexar a incidente). "Aplicar" abre a confirmação da
  triagem em massa já preenchida; quem confirma é a pessoa, com a auditoria e o desfazer de sempre. Os casos citados no
  texto viram links. Usa o mesmo caminho, a mesma chave, a mesma ligação por cliente e o mesmo limite do mês da conversa
  nos casos de uso. Pedir uma análise é de quem faz triagem (`findings:triage`): cada análise gasta do limite do mês, e
  só quem trata aproveita. No console, o painel do cliente passou a se chamar "IA nos casos de uso e na triagem".
  Detalhes em `docs/ARQUITETURA.md`, "Triagem com IA nos casos".
- **Arquivos:** `packages/shared/src/triage-ai.ts`; `apps/control-plane/src/detection-ai/`; `apps/api/src/detection-ai/`;
  `apps/web/src/features/detection-ai/` e `apps/web/src/features/cases/`; o nome do painel em `apps/console`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** `packages/shared` 1.046 ✔ (o contrato novo: referências, propostas, eventos, teto em bytes);
  `apps/control-plane` (ferramentas, prompt, cp-worker de ponta a ponta com a IA falsa, rota pública) ✔; `apps/api` 376
  sem banco ✔ (contexto, corte do pedido, conferência das propostas, repasse) e `test/triage-ai.test.ts` com banco, que
  roda na CI (papéis, isolamento entre clientes, ids que não vão à IA, nenhum alerta muda); `apps/web` 162 ✔ (a barra,
  os links das referências, os cartões, o "Aplicar" que abre a confirmação preenchida); `apps/console` 78 ✔. Tipos, lint
  e formatação ✔.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** com a IA ligada para um cliente de teste num nó que sincroniza com o plano de controle, abrir Casos,
  "Analisar casos ativos", conferir os links dos casos no texto e aplicar um cartão (a confirmação abre preenchida e a
  operação aparece no histórico com "Sugestão da IA" no motivo).
- **Riscos e pendências:** os nós da AWS ainda não sincronizam com o plano de controle (sem a identidade do nó da AWS),
  então nem a conversa nem a triagem aparecem neles até essa parte existir. O plano de controle publica sozinho ao
  mesclar; o nó e o painel precisam de uma versão nova e da promoção na frota.
