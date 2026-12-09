# IA nos casos de uso, parte 2: o servidor do cliente e a barra no painel (09/12/2026)

- **Por quê:** continuação da parte 1 (o plano de controle). O nó guarda o token curto da IA que vem na sincronização,
  monta o contexto do cliente e conversa com o plano de controle em nome da pessoa do painel; o painel ganha a barra.
  Desenho em docs/ARQUITETURA.md, "Conversa com a IA nos casos de uso".
- **O que mudou:**
  - **Worker:** anuncia a capacidade `detection_ai` em todo nó que sincroniza e guarda a seção `detectionAi` da resposta
    em `ControlPlaneSync.detectionAi` (coluna nova, nula; migration `20261211090000_detection_ai_session`), com o id do
    cliente do nó e a origem do plano de controle. IA desligada, plano de controle de antes (que recusa a capacidade e
    faz o nó refazer sem as opcionais) ou banco sem um cliente só: a coluna fica nula.
  - **API:** `GET /v1/detection-ai/status` (a barra aparece? o limite acabou? a pessoa pode implementar?) e
    `POST /v1/detection-ai/chat` (fluxo NDJSON). Os dois só para quem vê a tela (os administradores do cliente e da
    Verax). A conversa confere o token do cliente da sessão, monta o contexto com teto em tudo, corta o pedido para
    caber em 96 KB e confere de novo cada proposta contra o banco do nó: o caso de uso e os parâmetros existem e cabem
    nos limites, as listas citadas são deste cliente e do tipo certo. A que não passa vira "descartada".
  - **O contexto:** os casos de uso do catálogo (título, objetivo, situação neste cliente e os parâmetros com valor,
    padrão e limites), as regras e as listas exclusivas (sem os valores das listas), os alertas por regra e por dia dos
    últimos 14 dias com os descartados como falso positivo e os que viraram incidente, e até 12 amostras da evidência já
    mascarada, sem os ponteiros para o bucket do cliente. Nada de log bruto.
  - **Pedido de caso novo:** `POST /v1/detection-coverage/requests` aceita também `{ newCase: { title, description } }`
    (a proposta da IA que pede lógica nova no motor), só do administrador do cliente, até 20 por dia, gravado na trilha
    do cliente como `detection_coverage.request`. O servidor de antes recusa com 400 (e não tem a barra).
  - **Painel:** a barra "Conversar com a IA" na tela "Casos de uso" (só com o status ligado; limite usado: só o aviso),
    a resposta aos pedaços, os cartões de proposta com "Implementar", que abre o formulário de sempre já preenchido
    (parâmetros, regra, lista nova ou valores de uma lista, e o pedido de caso novo, só do administrador do cliente).
    Nada grava sem a pessoa confirmar. O histórico fica no `sessionStorage` da aba, um por cliente. Na demonstração, a
    resposta é fixa (`src/mocks/detection-ai-handlers.ts`).
- **O que fica guardado:** no nó, o token corrente (2 h) e, na trilha do cliente, `detection_ai.chat` com o número de
  mensagens. Nenhuma conversa. O log da conversa só tem contagens e o desfecho; nunca a pergunta, a resposta, o
  contexto, as propostas nem o token.
- **Compatibilidade:** só acrescenta (uma coluna nula, duas rotas, uma forma nova do pedido). A imagem anterior não lê a
  coluna. O `node.conf` não muda. Nos nós na AWS a sincronização não existe, então o status diz "desligada".
- **Testes:** conferência das propostas (parâmetros fora dos limites ou do passo, sem mudança, listas de outro cliente
  ou da finalidade errada, balanceador vindo da IA), leitura do NDJSON com tetos, corte do pedido, amostra sem os
  ponteiros e com teto, parâmetros lidos do contrato; no banco (CI): o worker guarda e apaga o token, o plano de
  controle de antes, o status por cliente e papel, a IA desligada e o limite sem chamar o plano de controle, o token de
  outro cliente, o contexto só do cliente da sessão (sem os valores das listas), as propostas conferidas, a recusa do
  plano de controle e a resposta fora do protocolo, a trilha sem o conteúdo, e nada de token, pergunta ou resposta no
  log. No painel: sem barra no servidor de antes e com a IA desligada, o aviso do limite, a resposta em cartões, a
  proposta fora do contrato descartada, "Implementar" abrindo o formulário e gravando pela rota de sempre (parâmetros,
  regra, lista e pedido), a Verax sem o botão do pedido, as recusas, o histórico por cliente e o guardado fora do formato;
  e o teste de navegador na demonstração. Nenhum teste chama a Anthropic.
