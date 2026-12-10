# Testes sem nome de cliente nem identificador real (10/12/2026)

- **Por quê:** o repositório é público e não pode ter o nome de um cliente, nem identificadores reais de conta ou de
  recurso. Dois testes ainda tinham o slug de um cliente real; um deles tinha também a conta e a distribuição da
  CloudFront da Verax.
- **O que mudou:** só nos testes, trocados por valores fictícios:
  - `apps/control-plane/src/fleet/aws-fleet-cloud.test.ts`: o slug do cliente virou `cliente-aws`, a conta virou
    `111122223333` (o exemplo da documentação da AWS) e a distribuição virou `E1EXEMPLO0000`;
  - `scripts/demo-cloudfront-function.test.mjs`: o endereço do painel virou `cliente-a.control.veraxsistemas.com.br`.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** os dois arquivos passam como antes.
- **Pendência:** o histórico do git continua com os valores antigos. Reescrever o histórico de um repositório público
  não os tira de cópias já feitas, por isso não foi feito.
