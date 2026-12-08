# A leitura do WAF respeita as regiões fora da leitura (08/12/2026)

- **Por quê:** a aba "Regiões" (#317) e a tela Bloqueios só com a leitura do WAF (#315) entraram em paralelo. A tarefa
  `waf-blocks` ainda lia as Web ACLs regionais de todas as regiões da conta, inclusive as que o cliente tirou da leitura.
- **O que mudou:** a tarefa seleciona as regiões fora da leitura (`REGION_EXCLUSIONS_SELECT`) e tira essas regiões da
  lista antes de chamar a AWS (`readRegions`, a regra única de `aws/onboarding/region-exclusions.ts`). As Web ACLs do
  CloudFront (escopo global) seguem lidas.
- **Arquivos:** `apps/api/src/waf-blocks/waf-blocks-job.ts`; `apps/api/test/waf-blocks.test.ts`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma. **API:** sem mudança de rota.
- **Testes:** os unitários do módulo (56 de 56) localmente; o caso novo com banco ("a região fora da leitura não é
  chamada na AWS") roda no CI.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências n/a · regras de
  segurança ✔ (só reduz chamadas à AWS).
