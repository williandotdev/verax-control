# Proposta: o log de autenticação da aplicação como fonte nova (09/12/2026)

> **Proposta para a decisão do responsável. Nada foi implementado.** A 990406 (falhas de login seguidas de sucesso, no
> motor do log do ALB) dispara com qualquer usuário que esquece a senha. O pedido é que ela use dois sinais que dependem
> da conta: (1) **5 contas diferentes ou mais no mesmo IP**; (2) **sucesso numa conta da lista de comprometidas**. Nem o
> log do ALB nem o do WAF registram o corpo do login: a conta não está em nenhuma fonte lida hoje. A parte do WAF
> (cabeçalho do visitante e JA4) está em outro trabalho e fica fora daqui.

**Resumo.** Uma linha JSON por login num grupo do CloudWatch Logs do cliente, lida pela tarefa nova `auth-insights` com
o Logs Insights, como o log do WAF. **O papel de leitura não muda.** A conta vira resumo HMAC com chave por cliente. As
regras 990800 e 990801 levam a 990406 a crítica. A lista de comprometidas vem do cliente; da Verax, só se decidido.

## 1. De onde vem e como a Verax lê

| Opção                                         | A favor                                                            | Contra                                                                                                      | Veredito        |
| --------------------------------------------- | ------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- | --------------- |
| **CloudWatch Logs do cliente, Logs Insights** | Papel de hoje; o cliente de consultas, o cursor e o medidor do WAF | US$ 0,005/GB varrido; uns 10 min de atraso; 10.000 linhas por consulta                                      | **Recomendada** |
| CloudWatch Logs pelo Wazuh                    | O módulo existe                                                    | Um documento por evento, a conta em claro no alerta, e a correlação por conta seria XML novo (proibido)     | Não             |
| `FilterLogEvents` e agregação no nó           | Sem custo de varredura                                             | Toda linha de login sai da conta, inclusive a conta de quem só errou; transferência de saída                | Reserva         |
| Assinatura do grupo (Firehose ou Lambda)      | Tempo real                                                         | Cria recurso e custo fixo na conta do cliente; quebra a promessa de só leitura                              | Não             |
| Cloud Logging da GCP (sink para o Pub/Sub)    | O leitor de Pub/Sub do nó da Verax                                 | O cliente cria sink, tópico e assinatura; cada mensagem traz a conta em claro                               | Fase 3          |
| Envio direto ao nó (HTTPS)                    | Serve a quem não tem nuvem                                         | Porta nova num nó que só tem o túnel, token por aplicação, o nó no caminho do login, evento perdido se cair | Não agora       |

**A leitura recomendada:**

- **Marcação:** em "Fontes de log", a linha do grupo ganha "Usar como log de autenticação", com o formato (seção 2), por
  quem tem `cloud_accounts:write`, com a trilha. Até 5 grupos por cliente, dentro dos 200 lidos de passagem.
- **Tabela própria (`AwsAuthLogSource`), sem categoria nova nem mudança no estado da fonte:** o painel de antes recusa
  categoria nova no esquema estrito, e o nó de antes, numa volta de versão, mandaria ao Wazuh um grupo autorizado (a
  tabela à parte ele só ignora).
- **A tarefa `auth-insights` copia o `waf-insights`:** concessão `SyncState`, cursor por grupo, janelas de 5 min
  consultadas 5 min depois do fim, até 3 por execução, salto depois de 6 h de atraso e o `insights-client.ts` (só
  `StartQuery`, `GetQueryResults` e `StopQuery`).
- **Uma consulta por janela, de texto fixo:** uma linha por endereço, conta, evento e resultado, com contagens. O nó
  troca a conta pelo resumo ao receber e descarta o texto. No teto de 10.000 linhas, a janela vira cinco consultas de
  1 min (mesmo volume varrido); se ainda bater, as contagens são piso. Sem lista de comprometidas e sem o rebaixamento
  por conta única (seção 5), os sucessos voltam só contados por endereço, sem a conta.
- **Regiões, saúde e medidor:** o grupo passa pelo `readRegionsOf`. A saúde usa os códigos do WAF e mais
  `auth_rows_capped`, `auth_format_invalid`, `account_masked` e `ip_looks_like_proxy`. O volume varrido vai para o
  `AnalyzedUsageDay` ("Analisado de passagem (fora do plano)"), e não para o `IngestUsage`, como no WAF.

```text
filter toMillis(@timestamp) >= <início> and toMillis(@timestamp) < <fim>
| filter event in ["login", "password_reset", "password_change"]
| stats count(*) as attempts, count_distinct(visitor) as visitors, min(@timestamp) as first_at,
        max(@timestamp) as last_at by ip, account, event, result
| limit 10000
```

**IAM e CloudFormation: nada muda.** A declaração `LerGruposDeLog` do modelo 6 já libera `logs:StartQuery`,
`logs:GetQueryResults` e `logs:FilterLogEvents` em `arn:aws:logs:*:<conta>:log-group:*`, e a `PararConsulta`, o
`logs:StopQuery`. Na pilha do modelo 5 ou anterior, o painel já pede "Atualize a pilha"; o usuário de leitura da VM
própria tem as mesmas declarações (`read-keys.ts`). O grupo de outra conta (uma conta central de logs) fica fora. O
`logs:Unmask` continua negado: se a proteção de dados do CloudWatch mascara o grupo (`EmailAddress`, `CpfCode-BR`,
`IpAddress`), a conta ou o IP chegam mascarados (`account_masked`). Saída: o cliente tira o campo da máscara ou a
aplicação grava o ID interno da conta.

## 2. Formato mínimo que a aplicação grava

Uma linha JSON por tentativa, numa linha só. Nunca a senha, o token, o cookie nem o corpo da requisição.

| Campo     | Obrigatório | Conteúdo                                                                                                        | No nó                                                                |
| --------- | ----------- | --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `ts`      | sim         | Horário do evento, ISO 8601 em UTC                                                                              | A janela usa o `@timestamp` do CloudWatch; `ts` vai para a evidência |
| `event`   | sim         | `login`; opcionais `password_reset` (pediu a recuperação) e `password_change` (trocou a senha)                  | Lista fixa                                                           |
| `result`  | sim         | `success` ou `failure`                                                                                          | Lista fixa                                                           |
| `account` | sim         | O que a pessoa digitou (e-mail, CPF ou ID), mesmo que a conta não exista                                        | Até 254 caracteres; normalizado e resumido na chegada                |
| `ip`      | sim         | O IP do cliente final, do `X-Forwarded-For` pela regra de proxies confiáveis da aplicação (o salto certo)       | `isIP`; IPv6 por /64, como no ALB                                    |
| `visitor` | não         | O identificador do navegador (cookie de longa duração), o mesmo valor que o WAF passar a registrar no cabeçalho | Até 128 caracteres; resumido como a conta                            |
| `route`   | não         | A rota do login, sem a query                                                                                    | Mascarada pelo `weblogs/path.ts`                                     |
| `reason`  | não         | `bad_password`, `unknown_account`, `locked` ou `mfa_failed`                                                     | Lista fixa                                                           |

```text
{"ts":"2026-12-09T14:03:12.481Z","event":"login","result":"failure","reason":"bad_password","account":"maria@example.com","ip":"203.0.113.45","visitor":"v-7f3a9c","route":"/api/auth/login"}
```

**Aplicação que já grava em outro formato** (em todo caso, o tipo da conta, e-mail, CPF ou ID interno, é declarado por
grupo e é o mesmo da lista de comprometidas):

- **JSON:** um mapeamento por grupo diz o caminho de cada campo (`user.email`, `req.ip`) e, para `event` e `result`, os
  valores de cada um (`"LOGIN_OK"` → `success`). Nomes conferidos (`^[A-Za-z_@][A-Za-z0-9_.@-]{0,99}$`, até 5 níveis),
  entre crases na consulta; valores literais (`[A-Za-z0-9_.:-]{1,40}`, até 10 por campo). Nenhuma expressão regular nem
  texto livre do cliente na consulta, como no WAF e nas regras por cliente. O grupo misturado (todo o log da aplicação)
  funciona, mas a consulta varre o grupo inteiro (seção 6).
- **Texto** (o log padrão do Keycloak, por exemplo): fora da fase 1. Na fase 3, modelos prontos da Verax (Keycloak e a
  exportação de atividade do Cognito), com o `parse` escrito por nós.
- **"Conferir formato"**, antes de salvar: uma consulta sobre a última hora devolve só contagens (linhas de login, cada
  campo obrigatório, IP inválido ou privado, conta mascarada). Nenhuma linha volta. Depois, IP privado ou poucos IPs com
  quase todos os logins (o do balanceador ou da CDN) dão `ip_looks_like_proxy`, e as regras por endereço desligam.

## 3. Privacidade e LGPD

Valem a regra de segurança 11 do `CLAUDE.md` e "Sem cópia de log bruto" da `ARQUITETURA.md`: o log fica na conta do
cliente, e nada é gravado por linha. A conta e o visitante, dados pessoais, só existem no nó como resumo.

- **O resumo:** `HMAC-SHA256(chave do cliente, tipo + "\n" + conta normalizada)`, em 32 hexadecimais: o formato do
  `baselineDigest` (cliente, tipo e valor), com outro sal. O da linha de base é o `tenantId`, que não é segredo: basta
  para um User-Agent, não para um CPF (são 10⁹, e um SHA-256 de sal conhecido se reverte em segundos numa GPU).
- **A chave:** 32 bytes aleatórios por cliente, gerados pelo worker e guardados no cofre de credenciais (como o token do
  Cloudflare). Só o worker a abre; a API exposta pelo túnel nunca a tem. Nó sem cofre: recurso indisponível.
- **Normalização:** e-mail aparado e em minúsculas; CPF com os 11 algarismos e os dígitos verificadores conferidos; ID
  aparado. Fora do tipo, o texto aparado e sem caracteres de controle (lixo também conta como conta diferente).

| O quê                                                    | Onde                               | Prazo                                             |
| -------------------------------------------------------- | ---------------------------------- | ------------------------------------------------- |
| A linha do log e a conta em claro                        | Conta do cliente (CloudWatch Logs) | O do cliente; nunca na Verax                      |
| A conta em claro no nó                                   | Memória do worker                  | Até virar resumo, na chegada da resposta          |
| Os pares (endereço, resumo da conta)                     | Memória do worker                  | 60 min (a maior janela)                           |
| Os sinais por endereço (só contagens: `AuthIpSignal`)    | Banco do nó                        | 2 h                                               |
| Os resumos das contas comprometidas                      | Banco do nó                        | A validade do lote (seção 4) ou até sair          |
| O achado: endereço, contagens, referência curta da conta | Banco do nó (`FindingEvidence`)    | Histórico do plano; amostras e ponteiros, 30 dias |
| A chave do resumo                                        | Cofre do nó                        | Enquanto o cliente existir                        |

- **No alerta:** título fixo, endereço, aplicação, rota mascarada, contagens (contas com falha, sucessos, tentativas,
  visitantes), "conta na lista de comprometidas" com o lote, a **referência curta** (`conta·3f9a1c`, 6 hex do resumo,
  para ver se dois alertas são da mesma conta) e até 5 ponteiros (grupo e minuto) para o cliente achar as linhas na
  própria conta. Nunca a conta em claro, nem no e-mail. Fase 2: "Conferir uma conta", que diz se a conta digitada é a do
  alerta.
- **LGPD:** legítimo interesse do controlador em segurança e prevenção a fraudes (art. 7º, IX); a Verax é operadora. O
  DPA precisa citar os identificadores de conta, tratados como resumo (pendência jurídica). Na exclusão do cliente, a
  chave é destruída, e o resumo que sobrar num backup perde o sentido.

## 4. A lista de contas comprometidas

- **Pelo cliente (recomendado, fase 2):** arquivo de texto pelo painel, uma conta por linha, com o tipo; até 10 mil
  linhas e 1 MB por envio. A API, sem a chave, cifra o arquivo com a chave pública do nó (o envelope do cofre) numa
  linha pendente; o worker abre, normaliza, grava os resumos e apaga a pendente. O corpo não vai para o log nem para a
  trilha, que guarda só contagens (válidas, inválidas, repetidas); a linha inválida é dita pelo número. Hashes prontos
  feitos pelo cliente exigiriam entregar a chave a ele, fora do cofre (decisão 1).
- **A Verax consultando vazamentos (fase 4, se decidido):** a busca por domínio do HIBP só cobre o domínio que o cliente
  prova ter (os funcionários, não os usuários finais); a consulta conta a conta manda cada e-mail a um terceiro; os
  feeds de infostealer pelo domínio do login são pagos e pedem contrato e DPA com o fornecedor.
- **Formato:** `CompromisedAccount` (resumo único por cliente, tipo, lote, inclusão, validade, troca de senha) e
  `CompromisedAccountBatch` (origem `client` ou `verax`, quem, quando, quantidade, validade, nota sem dado pessoal).
- **Teto:** 100 mil resumos e 50 lotes por cliente, sob o lock do cliente, como nas listas (uns 10 MB na memória).
- **Validade:** 90 dias por lote (de 7 a 365); a vencida sai da regra e é apagada no expurgo diário. Um `password_change`
  da conta a marca como "senha trocada em", e ela deixa de contar. A troca até 60 min depois de uma 990801 entra no
  mesmo achado (o atacante que troca a senha para ficar com a conta).
- **No painel:** em Casos de uso, "Exclusivos deste cliente", um bloco "Contas comprometidas" ao lado das listas: a
  quantidade em vigor, os lotes (data, origem, quem, quantidade, validade), "Enviar lista", "Remover lote" e "Remover
  uma conta" (digitada e resumida). Os resumos nunca são listados. Ler e gravar seguem `canReadDetectionRules` e
  `canWriteDetectionRules`; a trilha registra `compromised_accounts.batch_added`, `batch_removed` e `entry_removed`.
- **Por que não um tipo novo em `DetectionList`:** o `kind` novo quebraria o painel de antes (enum estrito), o teto de 5
  mil é pequeno e o valor não é texto editável. Fica o padrão (validade, nota, teto sob lock, trilha, a mesma seção),
  com tabela e rota próprias. Nada vai para a inteligência compartilhada: o resumo nem é comparável entre clientes.

## 5. As regras

Faixa nova, 990800 a 990809, no worker (`auth-insights/rules.ts`), a acrescentar na tabela de faixas da `ARQUITETURA.md`.

| Regra                                  | Nível                                                                                                    | Dispara quando                                                                                          | MITRE                |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | -------------------- |
| 990800 Muitas contas no mesmo endereço | 10; 12 se o endereço acertou alguma conta depois                                                         | N contas distintas com falha, do mesmo IP ou /64, em X min, com as falhas em 70% ou mais das tentativas | T1110.003, T1110.004 |
| 990801 Login em conta comprometida     | 7 sozinha; 10 se o endereço errou outras contas, é de hospedagem ou de IOC; 12 com 990800 ou 990406 dele | Sucesso numa conta da lista em vigor (um achado por conta e dia)                                        | T1078                |

**Parâmetros no caso de uso SC-0002, no modelo do #321:**

| Grupo (regra)           | Parâmetro                  | Padrão | Limites           |
| ----------------------- | -------------------------- | ------ | ----------------- |
| `accountSpray` (990800) | Contas distintas com falha | 5      | 3 a 500           |
|                         | Janela                     | 15 min | 5 a 60, de 5 em 5 |

- **Frase do efeito:** "Dispara quando o mesmo endereço erra o login em 5 contas diferentes em até 15 min. Atrás de rede
  compartilhada, 25." Com a fonte ligada, a nota "o log do balanceador não traz a conta" sai da tela.
- **Compatibilidade:** os parâmetros novos ficam numa coluna nova (`accountValues`), com rota própria. O `values` da
  versão 1 e o `GET /v1/detection-tunings` não mudam: o worker de antes leria uma chave nova no `values` como fora do
  formato e voltaria ao padrão das três regras (`loginTuningOf`).

**NAT e redes compartilhadas** (o limite 4 do comentário de `weblogs/engine.ts` e o `natKeysOf`):

- **Só contam as contas com falha**, e as falhas precisam ser 70% ou mais das tentativas do endereço. Empresa,
  universidade e CGNAT de operadora têm muitas contas num endereço, mas quase só sucessos.
- **Cara de rede compartilhada:** 5 contas ou mais com sucesso limpo (sem falha antes na janela) e sucessos pelo menos
  iguais às falhas. O limite vale 5 vezes (`LOGIN_TUNING_SHARED_FACTOR`), nunca mais, e a regra nunca se cala. Para
  fabricá-la, o atacante precisaria de 5 contas válidas; o sucesso em conta comprometida não conta como limpo.
- **Visitante:** N contas com falha do mesmo `visitor` disparam sem o fator (é um navegador, não uma rede). Muitos
  visitantes nunca rebaixam: o atacante joga o cookie fora a cada tentativa.
- **Isenções:** as listas `allow` e as fontes confiáveis do balanceador (`TrustedSources`), como o escritório do cliente
  ou o robô de QA que entra com contas de teste.

**A combinação com a 990406** (mesmo endereço, na janela dela):

| Situação                                                                                                   | Hoje            | Com o log de autenticação                                 |
| ---------------------------------------------------------------------------------------------------------- | --------------- | --------------------------------------------------------- |
| Sem log de autenticação na janela                                                                          | Alta ou crítica | Igual                                                     |
| O endereço errou N contas ou mais                                                                          | Alta            | Crítica (`many_accounts`); a senha redefinida não rebaixa |
| Sucesso numa conta comprometida                                                                            | Alta            | Crítica (`compromised_account`)                           |
| Todas as falhas na conta do sucesso, em ritmo humano, sem ferramenta nem sonda, abaixo de 5 vezes o limite | Alta            | Média (`single_account`), sem sumir: **decisão**          |
| Recuperação de senha e uma conta só                                                                        | Baixa           | Baixa                                                     |

- **Mecanismo:** o `auth-insights` grava, por janela e endereço, só contagens (`AuthIpSignal`, sem conta, 2 h), e o
  `web-logs` as lê como já lê os `baselines` (`EvaluateInput`). Com a fonte em `collecting`, a 990406 espera o cursor
  dela passar do sucesso (no máximo 20 min) e depois sai como hoje; a subida depois de já ter saído é o achado novo de
  escalada (`draft.ts`). A correlação fica no produto, como manda o `CLAUDE.md`.
- **Por que no motor, e não no ajuste de severidade:** para o evento do ALB, o sinal do log de autenticação vem de fora
  do evento (fraco), e pelo `severity-adjust.ts` sinal fraco não leva a crítico. Dentro da regra, leva.
- **Sinais do WAF:** os casos já agrupam por endereço; o visitante resumido vira mais uma chave do caso quando o WAF
  registrar o mesmo cookie (trabalho em curso). Sem regra cruzada nova com o WAF aqui.

## 6. Custo e compatibilidade

**Na conta do cliente** (preços de us-east-1; em sa-east-1 a ingestão custa mais). O mais barato é um grupo só de login
ou um índice de campo em `event`, criado pelo cliente.

| Item                                         | Base                                                            | Exemplo                                                                      |
| -------------------------------------------- | --------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| Gravar o log, se a aplicação ainda não grava | US$ 0,50/GB de ingestão; US$ 0,03/GB-mês de guarda              | 200 mil logins/dia × 300 B = 60 MB/dia: perto de US$ 1/mês                   |
| As consultas                                 | US$ 0,005/GB varrido, uma varredura por janela                  | Grupo só de login: centavos/mês. Grupo da aplicação com 20 GB/dia: US$ 3/mês |
| O teto                                       | 100 GB varridos por grupo e dia (uns US$ 0,50)                  | Passado, as janelas são puladas e contadas (`auth_scan_budget`)              |
| O CloudTrail                                 | Uns 300 `StartQuery` por grupo e dia, mais os `GetQueryResults` | Eventos de gestão na trilha do cliente                                       |

**No nó:** os pares têm teto de 200 mil por nó (uns 20 MB), divididos entre os grupos; no teto saem os de menos
tentativas, e a evidência diz que é piso. No banco, uns 15 MB por cliente com 100 mil contas, mais o `AuthIpSignal` de
2 h. O HMAC de até 10 mil linhas por janela não pesa. Nada entra no volume do plano.

**Compatibilidade:**

- **`node.conf` não muda** e não ganha segredo: a chave nasce no worker e vai para o cofre. A tarefa vem ligada com a
  versão e não faz nada até alguém marcar um grupo.
- **Painel novo em nó de antes:** as rotas novas dão 404, e o painel esconde a marcação, as contas comprometidas e os
  parâmetros novos, com o aviso de que chegam com a atualização (como no #321). **Painel de antes em nó novo:** nenhuma
  resposta existente muda de formato nem ganha categoria ou valor de enum.
- **Volta de versão:** o nó de antes ignora as tabelas novas, e o grupo marcado, que não está autorizado para o leitor
  genérico, não vai para o Wazuh. **Célula:** tudo por `tenantId`, uma chave por cliente, teste de isolamento A/B.

## 7. Fases, riscos e decisões em aberto

| Fase | Entrega                                                                                                                                      | Depende de             |
| ---- | -------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| 1    | Formato, marcação, "Conferir formato", `auth-insights`, a 990800 observando 72 h, os parâmetros no SC-0002, a saúde e o medidor do analisado | Nada                   |
| 2    | Chave no cofre, envio da lista, a 990801, o `password_change` e a combinação com a 990406 (subida e espera)                                  | Fase 1; decisões 1 e 3 |
| 3    | Mapeamento de JSON existente, modelos prontos (Keycloak e Cognito), GCP pelo Pub/Sub e, se pedida, a 990802 (uma conta, vários endereços)    | Demanda                |
| 4    | A Verax alimentando a lista                                                                                                                  | Decisão 2 e contrato   |

**Riscos:**

- **IP do salto errado:** confiar em qualquer `X-Forwarded-For` deixa o atacante escolher o IP; gravar o IP do proxy
  faz tudo parecer NAT. O `ip_looks_like_proxy` reduz, sem fechar: o sinal é tão bom quanto a aplicação que grava.
- **A chave:** perdida, a lista fica inútil (o cliente envia de novo); vazada com o banco, os resumos se revertem. Por
  isso fica só no cofre, fora do backup do banco.
- **Cota de consultas simultâneas** da conta, dividida com o WAF e com o cliente. **DPA:** revisar antes da fase 1.

**Decisões em aberto:**

1. A lista vai em claro pelo painel (proposta) ou como hashes prontos, entregando a chave ao cliente?
2. A Verax consulta vazamentos (fonte, custo, contrato), ou a lista vem só do cliente?
3. A 990406 de uma conta só, em ritmo humano, desce de alta para média?
4. A 990801 sozinha é média (proposta) ou alta?
5. Teto de 100 mil contas e validade padrão de 90 dias?
6. Amostra mascarada da conta no alerta (`m***@e***.com`) ou só a referência curta (proposta)?
7. Padrão da 990800: 5 contas em 15 min?
8. Volume analisado fora do plano, como no WAF?
