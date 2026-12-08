# Troca de máquina do nó com o Wazuh (migração e restauração)

Para o nó do perfil `standard` (com o Wazuh) que muda de máquina com o banco restaurado de um backup, e para o nó que
perdeu o volume do manager (ou o recebeu de uma cópia antiga). Vale para o nó na GCP, na AWS e na VM própria do cliente.

## O problema

O módulo da AWS do Wazuh guarda até onde leu cada fonte (o marcador: o último objeto de cada bucket, o fim do último
intervalo de cada stream do CloudWatch Logs) num SQLite do volume do manager, fora do banco do nó. Ele começa cada fonte
do maior entre o marcador e o `only_logs_after` da lista. Numa máquina nova, o banco vem do backup e o volume vem vazio:
sem o ponto de retomada, o `only_logs_after` era o início da coleta, e o módulo relia todos os dias da coleta. Efeitos:

- **alertas repetidos**, de tudo o que já tinha entrado;
- **a regra 100202 em massa** (sessão do papel de leitura usada fora do IP do nó, nível 12): os eventos relidos são as
  leituras do nó antigo, com o IP de saída antigo;
- **o volume contado de novo** no medidor de ingestão.

## O que o nó faz sozinho

- **O ponto de retomada** (`AwsSource.resumeFrom`; desenho em `docs/ARQUITETURA.md`, "Retomada sem o marcador do
  módulo"): a fonte que já leu algo recomeça do dia do último evento lido (`lastEventAt`, com 30 min de folga na
  virada do dia), e não do início da coleta. Vale para a trilha do CloudTrail, os flow logs, o export do GuardDuty, o
  WAF, os grupos do CloudWatch Logs e os buckets do cadastro anterior. A tarefa `wazuh-config` do worker o grava:
  - antes de o manager subir ou reiniciar de qualquer jeito: na partida do nó (o worker sobe antes do Wazuh), sem o
    sinal `applied` do host, e quando a lista do banco não é a que o host aplicou (o banco restaurado com o manager no
    ar). A lista que o manager lê já sai do dia certo, sem reinício a mais;
  - com o nó no ar, se o módulo perder o marcador da fonte (o volume novo) ou voltar para trás dele (o volume de uma
    cópia antiga): uma vez só, com um reinício do manager e o registro na trilha de auditoria do cliente
    (`cloud_account.aws_source_collection`, com `resumeFrom` e `resumeReason`).
- **O que ainda é relido:** no máximo o dia do último evento (o `only_logs_after` do Wazuh é um dia), com os alertas e o
  volume desse dia de novo. É o esperado.
- **O ponto só anda para a frente** e nunca muda porque o dia virou ou a leitura andou: com o marcador do módulo no
  lugar, a lista não muda e o manager não reinicia.

O host lê a lista direto do banco (o CLI `wazuh-sources`, que não depende da API), pelo `wazuh-up`, pelo timer de
15 min do `verax-wazuh-apply` e pelo `.path` dele, mesmo com o manager parado. Se ele aplicar a lista restaurada antes
de o worker gravar o ponto, o sinal `applied` passa a ser o dessa lista, e o worker não vê mais motivo para gravar antes
da partida: o Wazuh subiria relendo do início da coleta até o nó perceber o marcador perdido (o sinal `progress`, a cada
5 min), com mais um reinício. Os passos abaixo fecham essa corrida.

## O que o operador faz

### Antes, no nó antigo

1. Anote o IP de saída do nó antigo (`NODE_EGRESS_IPS` do `/etc/verax/node.conf`).
2. Pare a leitura sem tirar o banco do ar:

   ```bash
   sudo systemctl stop verax-update.timer verax-wazuh
   sudo docker compose ... stop api worker
   ```

   Com o Wazuh parado, o nó não lê mais as contas; com o worker parado, nada mais muda no banco. O backup fica com o
   último evento que o nó leu, e os dois nós não leem as mesmas contas ao mesmo tempo. Um evento que o nó antigo leia
   depois do backup é lido de novo pelo nó novo. O atualizador fica parado porque, numa versão nova, ele reinicia o nó e
   sobe o Wazuh.

3. Faça o último backup com o Postgres ainda no ar, rodando o script direto:

   ```bash
   sudo /opt/verax/bin/backup.sh
   ```

   O dump fica em `/var/lib/verax/backups` e vai para o bucket quando houver. Não use `systemctl start verax-backup`
   aqui: o serviço puxa o `verax-node` (`Wants=`), que puxa o Wazuh. Leve o dump para a máquina nova.

4. Desligue o nó antigo: `sudo systemctl disable --now verax-update.timer verax-backup.timer` e
   `sudo systemctl stop verax-node` (o `start.sh down`, que tira o Postgres do ar), ou desligue a VM. Parado só pelo
   `systemctl stop`, o backup diário e o atualizador subiriam o nó, e o Wazuh, de novo.

### Na máquina nova

5. **O IP de saída mudou?** O papel de leitura de cada cliente só aceita o nó vindo do IP da pilha (`NodeEgressIps`):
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

6. **Restaure o banco com o Wazuh e os gatilhos do host parados:**

   ```bash
   sudo systemctl stop verax-wazuh verax-wazuh-apply.timer verax-wazuh-apply.path verax-update.timer verax-backup.timer
   sudo docker compose ... stop api worker
   sudo docker compose ... exec -T postgres pg_restore -U verax -d verax --clean --if-exists < ARQUIVO.dump
   sudo rm -f /run/verax/wazuh-signal/applied
   sudo /opt/verax/bin/start.sh up
   ```

   - O `systemctl stop verax-wazuh` só para o manager e o indexer. O timer e o `.path` do `verax-wazuh-apply` param
     junto porque o `wazuh-apply.sh` aplica a lista mesmo com o manager parado (a configuração "para a próxima
     partida") e grava o sinal `applied` com ela. O atualizador e o backup diário param porque os dois trazem o Wazuh de
     volta (o atualizador numa versão nova; o `verax-backup` puxa o `verax-node`, que puxa o Wazuh).
   - Apagar o `applied` faz o worker ver uma partida: na primeira passagem da tarefa `wazuh-config`, ele grava o ponto
     de retomada antes de calcular a geração, mesmo que o sinal já fosse da lista restaurada (uma segunda tentativa de
     restauração, por exemplo).
   - O `start.sh up`, e não um `docker compose ... start api worker`, porque ele roda o `db-bootstrap` e as migrations
     antes de subir a API e o worker: o dump de um nó de versão anterior não tem as colunas novas (o `resumeFrom`
     incluído), e sem elas a tarefa `wazuh-config` e o CLI `wazuh-sources` falham. Ele não sobe o Wazuh. Não use
     `systemctl restart verax-node` aqui: o `verax-node` puxa o `verax-wazuh` junto (`Wants=`).

7. **Confira o ponto de retomada** 1 minuto depois (a tarefa `wazuh-config` roda a cada 30 s):

   ```bash
   sudo docker compose ... exec -T postgres psql -U verax -d verax -c 'SELECT kind, state, "stateCode", "collectFrom", "resumeFrom", "lastEventAt" FROM "AwsSource" WHERE "authorizedAt" IS NOT NULL AND "revokedAt" IS NULL ORDER BY kind'
   ```

   Toda fonte com `lastEventAt` tem o `resumeFrom` no dia dele (ou no dia anterior, se o último evento foi nos
   primeiros 30 min do dia, UTC). Os nomes das fontes não aparecem; só os dias. No log do worker, a tarefa
   `wazuh-config` conta as fontes em `sources.resumed`. Ficam sem `resumeFrom` (ou com o que veio do dump), e é o
   esperado:
   - a fonte que ainda não leu nada (`lastEventAt` vazio);
   - a que tem o último evento no dia do `collectFrom` (ou na primeira meia hora do dia seguinte): ela já começa desse
     dia;
   - a que está fora da lista (`ingestion_error` com um motivo de exclusão no `stateCode`, como `source_limit` ou
     `region_unsupported`): o manager não a lê.

   **Se a conferência falhar** (uma fonte fora desses casos sem o `resumeFrom` no dia do último evento), não suba o
   Wazuh:
   - veja o log do worker (`sudo docker compose ... logs --tail 100 worker`, a tarefa `wazuh-config`). Uma coluna que
     não existe é a migration que não rodou: rode o `start.sh up` de novo e leia a saída dele;
   - confira que o timer e o `.path` estão parados e que o `applied` não voltou:

     ```bash
     systemctl is-active verax-wazuh-apply.timer verax-wazuh-apply.path
     ls /run/verax/wazuh-signal
     ```

     Apague o `applied` de novo (`sudo rm -f /run/verax/wazuh-signal/applied`), espere 1 minuto e confira outra vez.

8. **Suba o Wazuh e religue os gatilhos:**

   ```bash
   sudo systemctl start verax-wazuh
   sudo systemctl start verax-wazuh-apply.timer verax-wazuh-apply.path verax-update.timer verax-backup.timer
   ```

   O `wazuh-up` aplica a lista do banco, já com o ponto, antes de subir o manager. Não deixe os gatilhos parados: sem o
   timer do `verax-wazuh-apply`, o prazo do IP anterior não é conferido, e sem o atualizador e o backup o nó fica sem
   versão nova e sem dump. Um reboot também os religa (estão habilitados).

9. **Confira o manager depois de subir:**

   ```bash
   sudo docker compose ... exec -T wazuh.manager sh -c "grep -o '<only_logs_after>[^<]*' /var/ossec/etc/ossec.conf | sort | uniq -c"
   ```

   O `ossec.conf` não tem mais o dia do início da coleta das fontes que já tinham lido algo.

10. **Acompanhe as primeiras horas:** os alertas da 100202 não devem trazer o IP antigo; o medidor deve mostrar no
    máximo um dia relido.

11. **Depois do prazo**, tire a linha `NODE_PREVIOUS_EGRESS_IPS` do `node.conf` (a regra já voltou sozinha no dia
    seguinte ao último; tirar antes do prazo muda a regra na hora, com um reinício do manager).

## Restauração no mesmo nó

Restaurar o banco no mesmo nó, com o volume do manager intacto, não relê nada: o módulo continua do marcador dele, que é
mais novo que o ponto de retomada. Siga os passos 6 a 8 do mesmo jeito (o `start.sh up` roda as migrations de um dump
de versão anterior). Se o volume do manager voltar de uma cópia antiga, o nó percebe o marcador atrás do último evento
lido e recomeça do dia dele (um reinício, com o registro na trilha).

## Limites

- O dia do último evento é relido inteiro: alertas e volume desse dia de novo.
- Um objeto do dia anterior ao ponto de retomada entregue com mais de 30 min de atraso, numa região que o módulo ainda
  não tinha lido nesse dia, fica de fora: o módulo começa cada região do maior entre o marcador dela e o ponto.
- Nos grupos do CloudWatch Logs, o ponto é o dia do evento mais recente do grupo, e o módulo guarda o fim lido de cada
  stream. O stream cujo fim lido é anterior ao ponto recomeça do ponto, e não do fim dele: um evento atrasado desse
  stream (um agente que volta a enviar o que guardou depois de dias sem rede), com horário entre o fim lido e o ponto,
  fica de fora. Isso vale também fora da troca de máquina, com o volume no lugar: o ponto anda a cada partida do nó e
  a cada mudança da lista. É o preço de não reler o grupo inteiro numa máquina nova.
- Sem o `NODE_PREVIOUS_EGRESS_IPS`, as leituras do nó antigo no dia relido viram a 100202: feche esses alertas como
  falso positivo da troca, com a justificativa.
- O ponto de retomada antes da partida depende de o worker rodar antes de o host ler a lista. Na partida normal do nó,
  o worker sobe no `start.sh up` e o `wazuh-up` ainda sobe o indexer antes de ler a lista; na restauração, o passo 6
  para os gatilhos do host e apaga o `applied`. Se o host aplicar a lista antes mesmo assim (o worker fora do ar na
  partida, ou a restauração com o Wazuh no ar), vale a retomada por marcador perdido, com o nó no ar: alguns minutos de
  releitura e um reinício a mais.
- O IP anterior vale para qualquer evento enquanto está no prazo, e não só para os do nó antigo: uma sessão do papel
  usada desse IP, nesse prazo, não vira alerta. Por isso o prazo é curto e a linha sai do `node.conf` depois.
