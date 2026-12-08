# Wazuh: a configuração gerada chega ao manager depois da primeira partida ⚠️ altera `infra/` (04/12/2026)

- **Defeito (produção, 04/12/2026, nó `NODE_PLATFORM=aws`, 1.7.0, Wazuh 4.14.9, `WAZUH_AGENTS=false`):** o
  `wazuh-apply.sh` gerava a configuração nova (o volume `manager-config` tinha o valor novo), reiniciava o mesmo
  contêiner do manager e gravava `applied=ok`, mas o `/var/ossec/etc/ossec.conf` que o manager lia continuava o da
  primeira partida. No reinício, o `0-wazuh-init` da imagem sai com 1 em `mount_permanent_data` (o volume
  `var/multigroups` vazio num nó sem grupos de agentes, e o `data_tmp` da imagem já apagado na primeira partida) antes
  do `mount_files`, que copia `/wazuh-config-mount`. Nenhuma mudança de fonte (autorizar, revogar, início da coleta,
  regras) chegava ao Wazuh depois da instalação, e o painel dizia que tinha sido aplicada. A volta à configuração
  anterior (sem o healthcheck) e o `wazuh-up` depois de um reboot ou de um `wazuh-down` tinham o mesmo defeito.
- **Desenho:** a troca é sempre **um contêiner novo só do manager** (`up --force-recreate --no-deps wazuh.manager`),
  no `wazuh-apply.sh` e no `start.sh wazuh-up`: o init roda do começo, com o `data_tmp` da imagem, o mesmo caminho da
  instalação e de uma atualização (o `ci-test.sh` já o exercita), sem escrever nada nosso na pasta do manager.
  **Conferência:** o job `manager-config-check` (o gerador com `--effective`, os volumes só leitura, sem rede, sem
  nenhuma capability: o root do job com o grupo `wazuh`, que lê a pasta do manager pelo grupo) imprime o hash do que o
  manager tem em `/var/ossec/etc` nos caminhos da configuração gerada; o sinal só diz ok com ele igual ao do gerador
  (sem o `authd.pass`, sem seguir link, sem contar os arquivos do manager) e com o manager saudável. A capability de
  ler tudo (`DAC_READ_SEARCH`), da primeira versão deste PR, saiu na revisão: no seccomp padrão do Docker, ela também
  libera o `open_by_handle_at` (o escape "Shocker"), num job que lê um volume escrito pelo manager. Conferido aqui com
  a imagem 4.14.9: como root sem capability, a leitura do `ossec.conf` é negada; como `root:wazuh`, o hash sai igual
  ao do gerador. Com a 4.14.11 (#271), o job usa a mesma imagem do manager, e o `0-wazuh-init` é o mesmo (conferido
  nas tags v4.14.9 e v4.14.11 do `wazuh-docker`, inclusive o `mount_permanent_data` que causa o defeito e o grupo
  `wazuh` com o gid 999). **Recuperação**, quando o contêiner novo sobe sem a configuração: a mesma cópia do init, de
  dentro do manager (`cp -r /wazuh-config-mount/etc /var/ossec/`, que mantém dono e modo, `root:wazuh 660` no
  `ossec.conf`), e o reinício do mesmo contêiner, que não depende do init. Ainda diferente: `applied=error` e a marca
  `unapplied` (as execuções seguintes só conferem, sem reiniciar em laço; `sudo systemctl restart verax-wazuh` tenta
  de novo). A conferência roda também a cada execução com a configuração que o manager deveria rodar (o timer de 15
  min), sem reiniciar: o manager que subiu de novo por fora com o volume de antes é visto e recebe a configuração de
  novo, e o `wazuh-up` chama o `wazuh-apply.sh` de novo depois de subir o manager, para conferir. Com o manager
  parado, não há o que conferir: a configuração fica pronta para a partida dele e o sinal fica como estava (antes,
  dizia ok sem conferir, e o manager que voltava no mesmo contêiner seguia com a de antes). O `wazuh-up` para o
  manager antes da primeira chamada: depois de uma queda do nó, o Docker o religa sozinho, e a chamada o subiria num
  contêiner novo antes da partida do próprio `wazuh-up` (duas partidas, e uma falha daquela conferência pararia o
  `wazuh-up`). Na conferência sem troca, o ok também pede o manager saudável: o contêiner do `wazuh-up` que não passou
  do healthcheck (caminho sem a volta à anterior) não vira "aplicada" a cada 15 min, e sim `applied=error`, sem
  reiniciar. O `seq` conta a recuperação e a troca feita por fora (a prova do dono dos alertas do CloudWatch Logs cai
  nesses casos). Avaliado e não escolhido como caminho principal: copiar a configuração para o volume `manager-etc`
  antes de reiniciar (escreveria na pasta de um manager que processa log de fora como root, e num volume ainda vazio,
  antes da primeira partida, quebraria o init); e pôr um arquivo no `var/multigroups` para o init não parar
  (dependeria do mesmo detalhe da imagem).
- **Por que os testes não pegaram:** o `tests/wazuh-apply-test.sh` simulava o Docker sem modelar o que o manager lê: o
  "reinício" só tirava a próxima saúde de uma lista, e saudável valia como aplicada. O `ci-test.sh` sobe a imagem de
  verdade, mas toda troca de configuração dele vinha junto com a rotação das senhas (o arquivo de ambiente muda, e o
  Compose recria o contêiner), então o reinício do mesmo contêiner nunca passou por ele, e ele nunca comparava o que o
  manager lê com o hash gerado. O `test-agents.sh` só faz a primeira partida.
- **Testes novos:** o Docker simulado do `wazuh-apply-test.sh` copia a configuração só num contêiner novo ou pela
  cópia de dentro do manager, como a 4.14.9 e a 4.14.11 (o mesmo init); cenários da fonte nova depois da instalação
  com o gerador e a conferência de verdade (byte a byte), do manager que sobe de novo por fora, do init que não copia
  nem no contêiner novo (a recuperação, e sem ela o erro sem laço), da conferência que não roda, do manager parado sem
  sinal, do manager que lê a gerada sem estar saudável e da célula. Contra o `wazuh-apply.sh` da main, 40 das 156
  verificações falham (entre elas "o ossec.conf e as regras que o manager lê são os gerados, byte a byte" com o sinal
  ok). No gerador, a classe `EffectiveTest` (com a guarda dos dois marcadores que o init troca no `ossec.conf` depois
  da cópia). No contrato da API (`apps/api/test/wazuh-contract.test.ts`), cada partida do manager contada antes, o
  reinício só depois da cópia de dentro dele, nenhum sinal com ele parado, o ok da conferência sem troca só com o
  healthcheck, a parada antes da primeira chamada no `wazuh-up` e o job só leitura e sem capability. No `ci-test.sh`,
  a conferência em cada subida e o item 11: com a imagem, o reinício do mesmo contêiner fica registrado, e o contêiner
  novo e a recuperação têm de fazer o manager ler a configuração gerada. No `aws-node-test.sh`, o `wazuh-up` com o
  contêiner novo e a ordem: a parada, a primeira chamada, a partida e a conferência. Os três ajustes da revisão (o job
  sem capability, a parada antes da primeira chamada e o ok só com o healthcheck) têm cada um o seu teste, que falha
  contra o head anterior do PR (3 verificações no `wazuh-apply-test.sh` e a ordem no `aws-node-test.sh`).
- **Arquivos:** `infra/node/bin/wazuh-apply.sh`, `infra/node/bin/start.sh`, `infra/node/compose.wazuh.yaml` (job
  `manager-config-check`), `infra/node/systemd/wazuh/verax-wazuh-apply.service` (`TimeoutStartSec` de 600 para 1200 s:
  até quatro partidas do manager), `infra/wazuh/scripts/render-manager-config.py` (`--effective`),
  `infra/wazuh/docker-compose.yml` (só o comentário: no EC2 legado a configuração já muda pela label, que recria o
  contêiner), `infra/wazuh/scripts/ci-test.sh`, `infra/node/tests/wazuh-apply-test.sh`,
  `infra/node/tests/aws-node-test.sh`, `infra/wazuh/tests/test_render_manager_config.py`,
  `apps/api/test/wazuh-contract.test.ts`, `infra/wazuh/README.md`, `docs/ARQUITETURA.md`,
  `docs/runbooks/homologacao-onboarding-aws.md` (H-26).
- **Dependências novas:** nenhuma. **IAM:** nenhum.
- **No nó já instalado:** a versão nova do pacote sobe o manager num contêiner novo no primeiro `wazuh-up`, e a
  conferência do timer acerta o que estiver diferente em até 15 min.
