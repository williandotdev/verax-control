import type { IpReputation } from '@verax/shared';
import { ipReputationLoadError, sharedIpReputation } from './ip-reputation.js';

/** O que a leitura usa do logger: só o aviso. */
interface WarnLogger {
  warn(context: object, message: string): void;
}

let warned = false;

/**
 * A reputação do IP de origem de um alerta, na leitura (`GET /v1/findings/:id/assessment`): calculada na hora, sem coluna
 * no banco. Sem IP, sem tabela ou sem nada a dizer, null. A tabela que não abriu é avisada no log uma vez por processo.
 */
export function findingReputation(sourceIp: string | null, logger: WarnLogger): IpReputation | null {
  if (sourceIp === null) return null;
  const table = sharedIpReputation();
  if (table === null) {
    if (!warned) {
      warned = true;
      logger.warn(
        { error: ipReputationLoadError() },
        'tabela de reputação de IP indisponível: os alertas saem sem a reputação',
      );
    }
    return null;
  }
  return table.reputationOf(sourceIp);
}
