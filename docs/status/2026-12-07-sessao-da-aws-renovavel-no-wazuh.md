# Sessão da AWS renovável no Wazuh fora da GCP e `run_failing` ⚠️ altera `infra/` e uma regra de segurança (07/12/2026)

- **Defeito (03-04/12/2026, nó `NODE_PLATFORM=aws`):** com o estado do módulo aws-s3 zerado e o `only_logs_after` de 11
  dias atrás, cada execução do CloudTrail (17 regiões, ~1,3 GB/dia) durava ~1 hora e terminava com
  `Returned exit code 1` / `Unknown error` / `Interval overtaken`, 15 vezes seguidas; a tabela `cloudtrail` do
  `s3_cloudtrail.db` ficou vazia (o módulo só grava os marcadores no fim), e cada execução releu o mesmo trecho: 36 h de
  fonte em `stalled`/`no_progress`, 21 milhões de eventos repetidos no analysisd e 30 GB num dia no medidor. Causa: fora
  da GCP, a sessão de 1 hora de cada conta ia pronta para o arquivo `credentials` do manager, que o botocore lê uma vez
  no começo da execução; a sessão de papel encadeado não passa de 1 hora. Na GCP não acontece (o
  `web_identity_token_file` é renovável).
- **Sessão renovável (VM própria e nó na AWS):** o CLI `aws-sessions` imprime cada sessão com a validade, conferida; o
  `aws-token.sh` confere bloco a bloco e linha a linha (cada conta uma vez, as cinco linhas na ordem, a validade no
  futuro e de no máximo 1 h + 15 min de folga) e grava o arquivo `sessions` (não mais o `credentials`), com a mesma
  troca atômica, 0600, o mesmo timer de 10 min e o mesmo sinal `aws-token`. O profile de cada conta leva
  `credential_process = /var/ossec/framework/python/bin/python3 -I /verax/aws-session.py verax-<conta>`: o ajudante
  (`infra/wazuh/scripts/aws-session.py`, montado só leitura no manager) recebe só o nome do profile (regex), lê o
  `sessions` e devolve a sessão daquela conta com `Expiration`; o botocore a trata como renovável e pede de novo quando
  faltam menos de 15 min. O gerador apaga o `credentials` que sobrou de uma versão anterior.
- **Regra de segurança que mudou:** "nunca `credential_process`" vira "só o `credential_process` do ajudante do nó":
  comando montado só de constantes do gerador e do nome do profile, comparado inteiro (outro programa, argumento ou
  profile de outra conta são recusados), executado sem shell e com o Python isolado; o ajudante só lê um arquivo de
  caminho fixo, não chama a AWS e não entra em papel nenhum. Nos nós da GCP, nenhum profile o tem. Dado do cliente
  continua sem virar execução.
- **A execução que termina com erro sem marcador novo (`stalled`/`run_failing`):** o exportador do sinal `progress` lê
  também o fim do `ossec.log` do manager (8 MB, só leitura) e monta a parte `runs`: por bucket, caminho, tipo e conta,
  as passagens seguidas do módulo com alguma execução terminada com erro, desde quando, o código da última e a última
  passagem em que todas deram certo (só linhas no formato exato do `wm_aws.c` 4.14.9, só campos conferidos, no máximo
  2000 buckets). A conta é por passagem porque o gerador escreve dois blocos do mesmo bucket, caminho, tipo e conta
  quando duas fontes dele foram autorizadas em dias diferentes, e a linha do módulo não os distingue: o bloco que dá
  certo não zera a conta do que falha. Com 3 seguidas e o marcador da fonte parado desde a primeira (o marcador por
  região separa a fonte do bloco que lê da do que falha), a fonte fica parada com o motivo novo `run_failing` (vale
  mais que o `no_progress`; no GuardDuty e
  no WAF, a execução do bucket dividido vale para as fontes de todas as contas), o worker avisa no log (ID interno,
  tipo, contagem e código, sem nome de conta nem bucket), conta no relatório da tarefa (`failingRuns`) e a mudança entra
  na trilha do cliente. O painel mostra "Parada" com o texto do motivo.
- **Testes:** `infra/wazuh/tests` (106, Python 3.12 em contêiner), `wazuh-apply-test.sh`, `wazuh-progress-test.sh` e
  `aws-node-test.sh` (contêiner Linux, usuário comum), `test-aws-profile.sh` com a imagem do Wazuh 4.14.9 (botocore
  1.34.135: assina com a sessão do arquivo, pede de novo perto do vencimento e assina com a nova depois da troca do
  arquivo), shellcheck; na API, `aws-sessions`, `wazuh-progress`, `wazuh-source-health` (unidade e integração com
  Postgres descartável) e `wazuh-config`; no front, `aws-onboarding-labels`; ESLint nos arquivos tocados e o typecheck
  da API e do front. O resto fica para o CI.
- **Fica para depois:** os grupos do CloudWatch Logs ainda não têm a contagem das execuções; o marcador do GuardDuty
  não tem região, e com dois blocos do mesmo bucket o que lê esconde o que falha depois do primeiro objeto novo; uma
  conta que fica de fora de uma renovação do `aws-token.sh` (erro transitório só dela) perde a sessão no arquivo, e a
  execução longa dela pode cair no pedido obrigatório do botocore (decisão pendente: guardar o bloco anterior ainda
  válido ou fazer o CLI sair com erro); o nó afetado precisa da versão nova (o `node.conf` não muda: o recurso liga
  pelo padrão da versão).
