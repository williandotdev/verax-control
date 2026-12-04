import { CLOSE_REASONS_BY_STATUS, type FindingStatus, isClosingStatus } from '@verax/shared';

/**
 * O corpo de `PATCH /v1/findings/:id/status` com o motivo do fechamento quando o status fecha o alerta (legítimo ou
 * resolvido): o primeiro motivo que cabe no status. Os testes que não tratam do motivo fecham alertas por aqui.
 */
export function closeBody(
  status: FindingStatus,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return isClosingStatus(status)
    ? { status, closeReason: CLOSE_REASONS_BY_STATUS[status][0], ...extra }
    : { status, ...extra };
}
