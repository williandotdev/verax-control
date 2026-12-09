# IA nos casos de uso, parte 1: o plano de controle (chave, ligação por cliente, limite e a conversa) (09/12/2026)

- **Por quê:** pedido do responsável. Uma barra de conversa com IA na tela "Casos de uso": o cliente conversa sobre os
  casos atuais, pede sugestões e descreve casos novos, e a IA propõe mudanças que a pessoa aplica com **Implementar**.
  Este PR é a parte do plano de controle; o servidor do cliente e a barra no painel vêm no PR seguinte. Desenho
  completo em docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso".
- **O que mudou:**
  - **Console (`/ia`):** cadastrar, trocar e remover a chave da API da Anthropic. A chave vai cifrada ao plano de
    controle (`@verax/vault-envelope`, rótulo próprio); a tela só mostra os últimos 4 caracteres. Toda mudança vai à
    auditoria (`ai.key_set`, `ai.key_replaced`, `ai.key_removed`), sem a chave.
  - **Console (detalhe do cliente, "IA nos casos de uso"):** ligar para o cliente (desligada por padrão) e o limite de
    gasto do mês em US$, com o gasto do mês até agora. Auditado (`tenant.console_request`, `detection_ai_settings`).
  - **Sincronização:** capacidade nova `detection_ai`. Para o nó que a anuncia, a resposta traz `detectionAi`: o token
    curto da IA (2 h, trocado a cada sincronização; o plano de controle guarda só o hash) e se o limite do mês acabou;
    `null` com a IA desligada ou sem chave.
  - **Conversa:** `POST /v1/node-ai/chat` no cp-public, repassado sem ler ao cp-worker (`/internal/node-ai/chat`), que
    confere o token, o cliente, a ligação, o limite e o ritmo, chama `claude-opus-5-5` com streaming e devolve NDJSON
    (texto, propostas conferidas com zod, propostas descartadas, fim ou erro). O custo de cada resposta (tokens × preço
    do modelo de cada tentativa) soma no gasto do mês; no limite, a próxima conversa é recusada.
  - **Chamada à IA:** `thinking: adaptive`, `effort: medium`, `max_tokens` 16.000, `tool_choice: auto`, quatro
    ferramentas só de proposta com `strict` e `eager_input_streaming`, cache do prompt (instruções, configuração,
    atividade, última mensagem), `stop_reason` conferido (recusa e corte) e **fallback do servidor ligado**
    (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`).
  - **Dependência nova:** `@anthropic-ai/sdk` 1.18.0 (versão fixa), só no `apps/control-plane`.
- **O que fica guardado:** só a chave cifrada, a ligação e o limite, os hashes dos tokens e o gasto do mês (tokens e
  custo), sob o cliente (sai com ele na exclusão). Nenhuma conversa. O log nunca leva prompt, resposta, amostras, token
  nem chave.
- **Compatibilidade:** os nós atuais não anunciam `detection_ai` e não mudam nada. Sem as variáveis do cofre, o console
  não cadastra (503) e a IA fica desligada para todos. Nenhuma mudança de infraestrutura: as duas variáveis novas vão no
  SSM (`/verax-cp/admin/AI_KEY_VAULT_PUBLIC_KEY` e `/verax-cp/worker/AI_KEY_VAULT_PRIVATE_KEY`), e a saída do plano de
  controle para a internet já é livre.
- **Testes:** cp-worker (token só com a IA ligada e a chave cadastrada, texto em streaming, proposta válida e inválida,
  custo com e sem fallback, recusa da IA, erro da API, limite do mês, IA desligada, token de outro cliente, nada de
  chave, token, prompt, resposta ou amostra no log), cp-admin (chave cifrada que só a privada abre, só o final na tela,
  auditoria sem a chave, limite inválido, sem sessão), cp-public (repasse e recusas), ferramentas no modo estrito,
  preços, envelope da chave e as telas do console sobre a API simulada. Nenhum teste chama a Anthropic.
- **Para ligar (o responsável):**
  1. Gerar o par do cofre da IA (RSA 3072) e gravar no SSM: a pública em `/verax-cp/admin/AI_KEY_VAULT_PUBLIC_KEY` e a
     privada em `/verax-cp/worker/AI_KEY_VAULT_PRIVATE_KEY` (PEM numa linha, com `\n`, ou o DER em base64), e reaplicar
     o `deploy.sh`.
  2. Cadastrar a chave da API no console (`/ia`).
  3. **Antes de ligar para um cliente, incluir a Anthropic como suboperadora no DPA dele.**
  4. Ligar no detalhe do cliente, com o limite do mês.
