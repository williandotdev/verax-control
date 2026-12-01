# Regras de detecção por cliente: cadastrar, observar e ligar

Como a equipe da Verax ajusta a detecção a um cliente sem mudar o código: limites de requisições por rota nos logs do
balanceador e listas de IOCs (os endereços de um incidente). Como funciona: `docs/ARQUITETURA.md`, "Regras de detecção
por cliente".

**Confidencialidade:** o que é do cliente (a rota, o nome do campo, o endereço do atacante) fica só no banco do nó dele,
cadastrado pelo painel. Nunca no repositório, num ticket público ou num commit. Os exemplos abaixo são fictícios.

## Antes de começar

- Você precisa ser `admin_verax`, com o cliente escolhido no seletor do topo. O administrador do cliente vê as regras, mas
  não muda nada.
- O limite por rota e o IOC no tráfego precisam dos ataques web pelos logs do ALB ligados no nó e do balanceador
  autorizado (`docs/runbooks/ataques-web.md`). O IOC nos alertas das outras fontes não depende disso.
- No painel: **Fontes e regras > Regras de detecção**.

## Limite de requisições numa rota (abuso de uma rota pesada, enumeração)

1. Descubra no log do balanceador (ou com o cliente) a rota e o volume normal dela. A rota é comparada já normalizada: em
   minúsculas, sem a query, sem `.` e `..`.
2. **Nova regra**, tipo "Limite de requisições por rota":
   - **Rota:** literal, com `*` no lugar de um trecho (`/api/*/consulta`) e no máximo um `**` para vários (`/api/**`);
   - **Métodos**, **respostas** (2xx a 5xx) e **User-Agents** (opcionais): o que conta. Nos User-Agents, um grupo
     (`script`, `browser`, `bot`, `tool`) ou uma família (`curl`, `python`, `go`...), separados por vírgula;
   - **Contar por:** o endereço de origem (um atacante) ou a família do User-Agent (muitos endereços com o mesmo script);
   - **Limite** e **janela** (de 1 a 60 min): por exemplo, 300 requisições em 1 min por endereço numa rota de consulta, ou
     2.000 em 5 min pela família `script` numa rota de exportação;
   - **Nível:** 10 (alta) é o comum; 12 (crítica) só para o que precisa de resposta imediata. **MITRE** opcional:
     `T1499.002` (inundação de serviço) para negação de serviço, `T1595` para enumeração;
   - **Isenções:** uma lista de endereços de finalidade "Isenção" (o monitor do cliente, o parceiro que integra pela API).
     A fonte confiável do cliente também cala a regra por endereço.
3. A regra nova **observa por 24 horas**: conta as detecções e não grava alerta. Confira a coluna "Detecções" no dia
   seguinte. Muitas: suba o limite ou isente quem é legítimo. Nenhuma, com o ataque conhecido no período: baixe o limite.
4. Depois da observação ela alerta sozinha. Para alertar já (um ataque em curso), abra a regra e use **Alertar já**.

## Lista de IOCs (a volta de um atacante)

1. **Nova lista**: tipo "Endereços e faixas (IP ou CIDR)", finalidade "IOC (acusa)", com um nome que diga o incidente.
2. Abra a lista e cole os endereços, um por linha (até 500 por vez; uma lista guarda até 5 mil). Aceita o endereço sozinho
   (`198.51.100.7`), a faixa (`198.51.100.0/24`) e IPv6. Faixa com bit de máquina (`198.51.100.7/24`) é recusada, com a
   linha. Use a nota para dizer de onde veio.
3. **Nova regra**, tipo "Endereços de uma lista de IOCs", marcando a lista e onde procurar: no tráfego dos balanceadores
   (cada requisição do endereço vira alerta) e na origem dos alertas das outras fontes (CloudTrail, GuardDuty, WAF, flow
   logs, CloudWatch Logs, GCP, Cloudflare, agentes).
4. O mesmo endereço é um alerta em aberto por hora, por regra e por fonte; os alertas dele caem num caso só ("Endereço de uma
   lista de IOCs do cliente"), venha de onde vier.

## Ajustar, desligar e apagar

- **Desligar** para de contar na passagem seguinte do worker (uns minutos), sem apagar nada; **Ligar** volta.
- A lista usada por uma regra não pode ser apagada: tire-a da regra antes (ou apague a regra).
- Para calar um caso conhecido (um endereço, a regra inteira), use a exceção de sempre, a partir do alerta: o recurso
  `detection:<id>` separa uma regra da outra.
- Tudo o que muda fica na trilha de auditoria do cliente, com o antes e o depois.

## Os tetos e o que a regra não faz

- 50 regras e 20 listas por cliente; 5 mil valores por lista.
- Nenhuma expressão regular: a rota é literal, e os valores das listas são comparados como estão.
- Atrás de uma CDN, o endereço que o balanceador vê é o da borda: o limite por endereço e o IOC no tráfego não acusam
  ninguém (o IOC nos alertas das outras fontes continua).
- As contagens da regra são aproximadas: um reinício do worker pode contar a mesma detecção de novo.
- Ainda não: os registros liberados e os cabeçalhos do WAF, o JA4, a contagem nos logs do CloudWatch, primeira vez e
  sequência entre regras.
