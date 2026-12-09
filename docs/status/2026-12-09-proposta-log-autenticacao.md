# Proposta: o log de autenticação da aplicação como fonte nova (09/12/2026)

- **Por quê:** a 990406 (falhas de login seguidas de sucesso, no motor do log do ALB) dispara com qualquer usuário que
  esquece a senha. O responsável quer que ela use dois sinais que dependem da conta: 5 contas ou mais no mesmo IP e
  sucesso numa conta da lista de comprometidas. Nem o log do ALB nem o do WAF trazem a conta.
- **O que mudou:** só documentação. A proposta está em
  [`docs/propostas/2026-12-09-log-de-autenticacao.md`](../propostas/2026-12-09-log-de-autenticacao.md) e cobre:
  - a fonte: o grupo do CloudWatch Logs da aplicação, lido por consultas do Logs Insights numa tarefa nova
    (`auth-insights`), sem mudar o papel de leitura;
  - o formato mínimo da linha JSON e o mapeamento de formatos existentes;
  - a privacidade: a conta como resumo HMAC com chave por cliente, guardada no cofre;
  - a lista de contas comprometidas;
  - as regras 990800 e 990801, os parâmetros no SC-0002, o cuidado com NAT e a combinação com a 990406;
  - o custo e a compatibilidade;
  - as fases, os riscos e 8 decisões em aberto.
- **Arquivos:** `docs/propostas/2026-12-09-log-de-autenticacao.md` (pasta nova) e este registro.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** não se aplicam; Prettier nos dois arquivos.
- **Definição de pronto:** documentação ✔ · regras de segurança ✔ (sem nome de cliente, conta AWS real ou dado de
  produção; exemplos com `example.com` e o IP de documentação `203.0.113.45`)
- **Riscos e pendências:** nada é implementado antes das decisões do responsável (seção 7 da proposta). O texto do DPA
  precisa de revisão jurídica antes da fase 1 chegar a um cliente.
