# Inteligência compartilhada, fase 1: indicador de atacante confirmado num cliente protege os outros ⚠️ altera o banco (migration) e o contrato da sincronização (07/12/2026)

- **Por quê:** aprovado pelo responsável em 04/12/2026 ("pode sim"): o indicador de um atacante confirmado num incidente
  de um cliente passa a proteger os outros, sem identificar de onde veio. Exige uma linha nova nos Termos e no DPA, por
  isso nasce desligado no plano de controle (`SHARED_INTEL_ENABLED=false`).
- **Desenho** (`docs/ARQUITETURA.md`, seção nova "Inteligência compartilhada"): o nó manda os indicadores pelo canal que já
  existe (`POST /v1/node-sync`, capacidade nova `shared_intel`), o plano de controle junta e publica uma lista assinada
  (Ed25519) igual para todos, e o nó a confere com a chave fixada no código e a usa como lista de IOCs gerenciada pela
  Verax (990604 no tráfego do balanceador, 990605 nos alertas das outras fontes, sinal `ip_seen_elsewhere` na severidade).
- **Critério de confirmado, alerta por alerta:** o alerta num incidente (a promoção por quem tem `incidents:write`) e
  resolvido como `true_positive` ou `contained`; das fontes de detecção; dos últimos 30 dias; fora os próprios alertas
  990604 e 990605. Aberto ou em análise não basta: a promoção leva todos os alertas pendentes do caso, inclusive o IP do
  escritório do próprio cliente num caso de trilha.
- **O que sai do nó:** só o IP (/32, ou a rede /64 do IPv6), as famílias de ferramenta de ataque da evidência do
  balanceador e os dias (sem hora), até 300, e só quando o plano de controle pede. Nunca o cliente, conta, usuário, rota,
  host, horário ou evento. O nó não manda faixas reservadas e CGNAT, grandes nuvens e CDNs (pelo ASN), redes móveis e
  residenciais, nem o que está nas listas de isenção do cliente (no IPv6, também a /64 com uma isenção mais estreita).
- **Quem contribui:** só o nó gerenciado de cliente (`NODE_PLATFORM=gcp`, `PLAN` diferente de `interno`, e o plano de
  controle só aceita de quem chega com `gcp_identity`). O nó na VM do cliente (ele tem a chave e o banco) e o da Verax só
  recebem a lista. O log de cada sincronização traz, por cliente, `sharedIntelNew` (indicadores novos), para notar
  inundação.
- **Efeito:** todo indicador em vigor eleva um degrau a severidade do alerta de origem; os alertas 990604 e 990605 só
  saem do indicador confirmado em pelo menos 2 outros clientes (`SHARED_INTEL_ALERT_MIN_CUSTOMERS`): um cliente sozinho
  não cria detecção nos outros.
- **Plano de controle:** guarda o que cada nó mandou sob o cliente; refaz a lista de hora em hora (quantos clientes, a
  primeira e a última vez, sem dizer quais), tira faixas reservadas, os IPs de saída dos nós, `SHARED_INTEL_EXCLUDED_CIDRS`,
  o vencido e o do futuro; assina e manda só a quem tem outra versão. Refaz na hora quando a chave ou
  `SHARED_INTEL_EXCLUDED_CIDRS` mudam (a retirada de emergência de um indicador). Variáveis novas só do cp-worker:
  `SHARED_INTEL_ENABLED`, `SHARED_INTEL_SIGNING_KEY` (segredo, SSM, uma linha em DER base64url) e
  `SHARED_INTEL_EXCLUDED_CIDRS`.
- **Desligar retira:** a resposta leva `enabled`; desligada, o nó apaga a lista guardada na hora, e o cp-worker apaga a
  lista publicada e as contribuições.
- **Painel:** `GET /v1/shared-intel` (administradores; nenhum indicador na resposta) e o quadro "Proteção compartilhada
  da Verax" (Gerenciada pela Verax) na tela Regras de detecção do cliente, só quando a Verax ligou (desligada, o padrão,
  o quadro não aparece; o mock da demonstração também responde desligada).
- **Rascunho legal:** `docs/rascunhos/inteligencia-compartilhada-termos-dpa.md`, marcado para revisão do responsável e do
  jurídico, não publicado. **Roteiro:** `docs/runbooks/inteligencia-compartilhada.md` (gerar a chave, fixar, guardar no
  SSM, ligar, retirar um indicador, trocar e desligar).
- **Arquivos:** `packages/shared/src/shared-intel.ts` (novo), `node-sync.ts`, `finding-triage.ts`; `apps/control-plane/src/shared-intel/`
  (novo), `node-sync/node-sync.service.ts`, `node-sync.module.ts`, `firestore/collections.ts`, `common/config/env.schema.ts`;
  `apps/api/src/shared-intel/` (novo), `control-plane-sync/`, `detection-rules/` (`compile.ts`, `ioc-findings.ts`,
  `tenant-rules.ts`), `alerts/finding-store.ts`, `cases/case-key.ts`, `weblogs/` (`detections.ts`, `collect/`),
  `worker.ts`, `app.module.ts`, migration `20261209120000_shared_intel`; `apps/web` (o quadro, o hook e o mock);
  `detections/catalog/SC-0038.json`; docs.
- **Dependências novas:** nenhuma (Ed25519 do `node:crypto`).
- **Testes:** ver o corpo do PR (o que rodou aqui e o que fica para o CI).
- **Limites:** o nó na AWS não sincroniza com o plano de controle (sem a identidade dele lá), então não manda nem recebe
  a lista até essa entrega; a chave pública fixada no código está vazia até o responsável gerar o par (roteiro). O filtro
  de "só este nó confirmou" usa o que o nó mandou na última chamada: o indicador que ele deixa de mandar volta a contar
  este nó como outro cliente até a lista seguinte (até 1 h); confirmado só por ele, isso só eleva a severidade, e com ele
  e mais um cliente sai o alerta nessa janela. Fora desta fase: JA4 (o contrato aceita, nenhuma fonte tem), bloqueio pela
  lista, lista de permissão no console e a opção de o cliente não contribuir.
- **Desvio:** na junção com a main de 08/12/2026, o #277 passou a usar a 990603 (impressão JA4 no log do WAF) e o
  catálogo até o SC-0037. As regras da inteligência compartilhada passaram a 990604 (no tráfego do balanceador) e 990605
  (em outro alerta), e o cenário a SC-0038. Nada foi publicado com os números de antes.
