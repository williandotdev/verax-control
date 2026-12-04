-- Os avisos do bloqueio no WAF: o IP entrou na lista da Verax (`waf_block_applied`) e a escrita falhou de vez
-- (`waf_block_failed`). Só acrescenta valores ao tipo; fora de uma transação explícita, como a migration do contato de
-- escalonamento (`20261110100000_escalation_contact`): um valor novo de enum só pode ser usado depois do COMMIT dele, e
-- a migration seguinte (`20261208110000_waf_blocking`) é a primeira a usá-los. A imagem anterior do nó não lê nem
-- grava esses valores.

-- AlterEnum
ALTER TYPE "NotificationKind" ADD VALUE 'waf_block_applied';
ALTER TYPE "NotificationKind" ADD VALUE 'waf_block_failed';
