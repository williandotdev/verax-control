# Troca de máquina do nó com o Wazuh (migração e restauração)

Para o nó do perfil `standard` (com o Wazuh) que muda de máquina com o banco restaurado de um backup, e para o nó que
perdeu o volume do manager (ou o recebeu de uma cópia antiga). Vale para o nó na GCP, na AWS e na VM própria do cliente.

## O problema

O módulo da AWS do Wazuh guarda até onde leu cada fonte (o marcador: o último objeto de cada bucket, o fim do último
intervalo de cada grupo do CloudWatch Logs) num SQLite do volume do manager, fora do banco do nó. Ele começa cada fonte
do maior entre o marcador e o `only_logs_after` da lista. Numa máquina nova, o banco vem do backup e o volume vem vazio:
sem o ponto de retomada, o `only_logs_after` era o início da coleta, e o módulo relia todos os dias da coleta. Efeitos:

- **alertas repetidos**, de tudo o que já tinha entrado;
- **a regra 100202 em massa** (sessão do papel de leitura usada fora do IP do nó, nível 12): os eventos relidos são as
  leituras do nó antigo, com o IP de saída antigo;
- **o volume contado de novo** no medidor de ingestão.

## O que o nó faz sozinho

- **O ponto de retomada** (`AwsSource.resumeFrom`; desenho em `docs/ARQUITETURA.md`, "Retomada sem o marcador do
  módulo"): a fonte que já leu algo recomeça do dia do último evento lido (`lastEventAt`, com 30 min de folga na
  virada do dia), e não do início da coleta. Vale para a trilha do CloudTrail, os flow logs, o export do GuardDuty, o WAF,
  os grupos do CloudWatch Logs e os buckets do cadastro anterior. A tarefa `wazuh-config` do worker o grava:
  - antes de o manager subir ou reiniciar de qualquer jeito: na partida do nó (o worker sobe antes do Wazuh) e quando a
    lista do banco não é a que o host aplicou (o banco restaurado com o manager no ar). A lista que o manager lê já sai
    do dia certo, sem reinício a mais;
  - com o nó no ar, se o módulo perder o marcador da fonte (o volume novo) ou voltar para trás dele (o volume de uma
    cópia antiga): uma vez só, com um reinício do manager e o registro na trilha de auditoria do cliente
    (`cloud_account.aws_source_collection`, com `resumeFrom` e `resumeReason`).
- **O que ainda é relido:** no máximo o dia do último evento (o `only_logs_after` do Wazuh é um dia), com os alertas e o
  volume desse dia de novo. É o esperado.
- **O ponto só anda para a frente** e nunca muda porque o dia virou ou a leitura andou: com o marcador do módulo no
  lugar, a lista não muda e o manager não reinicia.

## O que o operador faz

### Antes, no nó antigo

1. Anote o IP de saída do nó antigo (`NODE_EGRESS_IPS` do `/etc/verax/node.conf`).
2. Pare o nó antigo antes do último backup (`sudo systemctl stop verax-wazuh verax-node`): o backup fica com o último
   evento que ele leu, e os dois nós não leem as mesmas contas ao mesmo tempo. Um evento que o nó antigo leia depois do
   backup é lido de novo pelo nó novo.
3. Faça o backup do banco e leve o dump para a máquina nova (o `verax-backup` do nó: `/var/lib/verax/backups`, e o bucket
   quando houver).

### Na máquina nova

4. **O IP de saída mudou?** O papel de leitura de cada cliente só aceita o nó vindo do IP da pilha (`NodeEgressIps`):
   cada cliente atualiza a pilha com o IP novo (`docs/runbooks/onboarding-cliente.md`). No `node.conf` novo, além do
   `NODE_EGRESS_IPS` novo, ponha o IP antigo com o último dia (UTC) em que ele ainda conta como do nó:

   ```bash
   NODE_PREVIOUS_EGRESS_IPS=<IP antigo>/32@<AAAA-MM-DD>
   ```

   Até 4, separados por vírgula. Use o dia da troca mais 2 (o dia relido e a sessão do nó antigo, que vale até 1
   hora, entram nesse prazo). O gerador só usa o IP com o último dia de hoje a 7 dias à frente, e confere o prazo a cada
   geração: no dia seguinte ao último, a regra volta a ser só a do IP novo (com um reinício do manager pelo timer de
   15 min). Sem a data, vencido ou com prazo maior, não vale: o IP que o nó largou pode ir para outro cliente da nuvem,
   e uma sessão do papel usada de lá precisa virar alerta. Fora do formato, o `wazuh-apply.sh` avisa no journal do
   `verax-wazuh-apply` e as regras saem só com o IP novo.

5. **Restaure o banco com o Wazuh parado**, e só suba o Wazuh depois de o worker gravar o ponto de retomada:
   - pare o Wazuh (`sudo systemctl stop verax-wazuh`), depois a API e o worker (`docker compose ... stop api worker`),
     e restaure o dump (o `pg_restore` de `docs/runbooks/no-verax.md`, "Backups e restauração");
   - volte só a API e o worker (`docker compose ... start api worker`). Não use `systemctl restart verax-node` aqui: o
     `verax-node` puxa o `verax-wazuh` junto (`Wants=`), e o Wazuh subiria antes da conferência abaixo;
   - espere 1 minuto (a tarefa `wazuh-config` roda a cada 30 s) e confira o banco:

     ```bash
     sudo docker compose ... exec -T postgres psql -U verax -d verax -c 'SELECT kind, "collectFrom", "resumeFrom", "lastEventAt" FROM "AwsSource" WHERE "authorizedAt" IS NOT NULL AND "revokedAt" IS NULL ORDER BY kind'
     ```

     Toda fonte com `lastEventAt` tem o `resumeFrom` no dia dele (ou no dia anterior, se o último evento foi nos
     primeiros 30 min do dia, UTC). Os nomes das fontes não aparecem; só os dias. No log do worker, a tarefa
     `wazuh-config` conta as fontes em `sources.resumed`;

   - só então suba o Wazuh (`sudo systemctl start verax-wazuh`).

   **Por que nessa ordem.** O host lê a lista direto do banco (o CLI `wazuh-sources`), no `wazuh-up` e a cada 15 min
   pelo timer do `verax-wazuh-apply`. Com o Wazuh no ar e o worker parado durante a restauração, o timer pode aplicar a
   lista do banco restaurado antes de o worker gravar o ponto: o módulo começaria a reler do início da coleta até o nó
   perceber o marcador perdido (o sinal `progress`, a cada 5 min) e recomeçar do dia certo, com mais um reinício. São
   minutos de alertas repetidos, e não horas, mas a ordem acima não deixa acontecer.

6. **Confira o manager depois de subir:**

   ```bash
   sudo docker compose ... exec -T wazuh.manager sh -c "grep -o '<only_logs_after>[^<]*' /var/ossec/etc/ossec.conf | sort | uniq -c"
   ```

   O `ossec.conf` não tem mais o dia do início da coleta das fontes que já tinham lido algo.

7. **Acompanhe as primeiras horas:** os alertas da 100202 não devem trazer o IP antigo; o medidor deve mostrar no
   máximo um dia relido.

8. **Depois do prazo**, tire a linha `NODE_PREVIOUS_EGRESS_IPS` do `node.conf` (a regra já voltou sozinha no dia
   seguinte ao último; tirar antes do prazo muda a regra na hora, com um reinício do manager).

## Restauração no mesmo nó

Restaurar o banco no mesmo nó, com o volume do manager intacto, não relê nada: o módulo continua do marcador dele, que é
mais novo que o ponto de retomada. Se o volume do manager voltar de uma cópia antiga, o nó percebe o marcador atrás do
último evento lido e recomeça do dia dele (um reinício, com o registro na trilha).

## Limites

- O dia do último evento é relido inteiro: alertas e volume desse dia de novo.
- Um objeto do dia anterior ao ponto de retomada entregue com mais de 30 min de atraso, numa região que o módulo ainda
  não tinha lido nesse dia, fica de fora: o módulo começa cada região do maior entre o marcador dela e o ponto.
- Sem o `NODE_PREVIOUS_EGRESS_IPS`, as leituras do nó antigo no dia relido viram a 100202: feche esses alertas como
  falso positivo da troca, com a justificativa.
- O ponto de retomada antes da partida depende de o worker rodar antes de o host ler a lista. Na partida normal do nó,
  o worker sobe no `start.sh up` e o `wazuh-up` ainda sobe o indexer antes de ler a lista; na restauração, a ordem do
  passo 5 garante. Se o host aplicar a lista antes (o worker fora do ar, por exemplo), vale a retomada por marcador
  perdido, com o nó no ar: alguns minutos de releitura e um reinício a mais.
- O IP anterior vale para qualquer evento enquanto está no prazo, e não só para os do nó antigo: uma sessão do papel
  usada desse IP, nesse prazo, não vira alerta. Por isso o prazo é curto e a linha sai do `node.conf` depois.
