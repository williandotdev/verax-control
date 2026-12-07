# RASCUNHO: inteligência compartilhada nos Termos de uso e no DPA

> **RASCUNHO PARA REVISÃO DO RESPONSÁVEL E DO JURÍDICO. NÃO PUBLICADO.** Nada aqui vale até ser revisado, ajustado e
> publicado pelo console (`/v1/admin/legal`: rascunho do texto, revisão e publicação com a versão digitada de novo). A
> inteligência compartilhada só pode ser ligada no plano de controle depois da publicação
> (`docs/runbooks/inteligencia-compartilhada.md`).

Os textos legais vigentes vivem no banco do plano de controle (Termos de uso, Política de privacidade e DPA, versionados);
este arquivo só propõe o que acrescentar a eles. A numeração das cláusulas fica a critério de quem revisa.

## Termos de uso: cláusula nova

**Inteligência compartilhada de ameaças.** Para proteger todos os clientes, a Verax usa os indicadores técnicos de
atacantes confirmados em incidentes de um cliente para detectar o mesmo atacante nos ambientes dos demais. Quando uma
pessoa autorizada encerra como ataque confirmado (verdadeiro positivo ou contido) um alerta que faz parte de um incidente
no ambiente do Cliente, o endereço IP de origem do atacante (ou a rede /64, no IPv6), as famílias de ferramenta de ataque
identificadas e as datas (dia, sem horário) em que ele foi visto podem ser incluídos numa lista mantida pela Verax. Só
contribuem para a lista os ambientes operados pela Verax; os ambientes instalados em infraestrutura do próprio Cliente
recebem a proteção, sem contribuir. A lista nunca identifica o Cliente, as contas, os usuários, os sistemas ou os dados
dele, nem de qual cliente veio cada indicador; ela informa apenas em quantos clientes o indicador foi confirmado. Cada
indicador deixa de valer 30 (trinta) dias depois da última confirmação. Ficam fora da lista endereços de redes privadas e
compartilhadas (incluindo CGNAT e redes de operadoras móveis e residenciais), de grandes provedores de nuvem e CDN, os da
própria Verax e os que o Cliente declarar como legítimos. O Cliente recebe, em contrapartida, a proteção da mesma lista no
seu ambiente: o indicador confirmado em outro cliente ajusta a severidade dos alertas, e o confirmado em pelo menos dois
outros clientes gera também um alerta próprio. Nenhuma ação de bloqueio é tomada pela lista sem a autorização prevista
nestes Termos.

## DPA: acréscimos

**1. Finalidade (acrescentar à lista de finalidades do tratamento).** Segurança da informação e prevenção a fraudes em
benefício do Controlador e dos demais clientes do Operador: detecção, nos ambientes dos clientes, de atacantes
confirmados em incidentes de segurança de qualquer cliente (inteligência compartilhada de ameaças).

**2. Dados tratados para essa finalidade.** Exclusivamente os indicadores técnicos do atacante, tirados dos alertas que
uma pessoa autorizada encerrou como ataque confirmado num incidente: o endereço IP de origem (ou a rede /64, no IPv6),
as famílias de ferramenta de ataque e as datas (dia) em que o indicador foi visto. Não são
tratados para essa finalidade dados do Controlador, dos titulares cujos dados ele trata, dos seus usuários ou dos seus
sistemas, nem registros de log brutos. Endereços IP de atacantes podem, em tese, ser dados pessoais de terceiros; o
tratamento se apoia no legítimo interesse (art. 7º, IX, e art. 10 da LGPD) para a segurança e a prevenção a fraudes, é
limitado ao mínimo necessário e exclui as redes em que um endereço tende a ser compartilhado por muitas pessoas.

**3. Anonimização em relação ao Controlador.** O Operador não revela a outros clientes, em nenhuma hipótese, de qual
cliente veio um indicador. A lista distribuída aos clientes contém, de cada indicador, apenas a quantidade de clientes
que o confirmaram e as datas; ela é assinada digitalmente pelo Operador e é a mesma para todos os clientes.

**4. Retenção.** O indicador deixa de valer 30 (trinta) dias depois da última confirmação; a lista distribuída tem
validade de 7 (sete) dias e é substituída a cada atualização. O que foi enviado pelo ambiente do Controlador é substituído
a cada envio e eliminado quando a funcionalidade é desligada ou quando o contrato termina, junto com os demais dados do
Controlador no plano de controle. Desligada a funcionalidade, a lista publicada e as cópias dela nos ambientes dos
clientes também são eliminadas.

**5. Suboperadores.** Sem suboperador novo: a lista é montada e distribuída pela infraestrutura do Operador já listada no
DPA.

## Pontos para o jurídico decidir

- Se o Cliente pode optar por não contribuir (hoje a fase 1 não tem essa opção; a contribuição é por contrato) e se pode
  optar por não receber a proteção.
- Se o texto deve dizer que só os ambientes operados pela Verax contribuem (a fase 1 é assim: o nó instalado na
  infraestrutura do Cliente só recebe a lista, porque o Cliente controla o que ele mandaria).
- Se a cláusula entra para os contratos vigentes por aditivo ou só nas versões novas dos Termos e do DPA aceitas a
  partir da publicação.
- A base legal: legítimo interesse (proposta acima) e a necessidade, ou não, de um relatório de impacto (RIPD) para essa
  finalidade.
- O texto da Política de privacidade do site, se ela citar as finalidades do tratamento feito pela Verax como operadora.
