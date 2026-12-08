import {
  DEFAULT_LOGIN_TUNING,
  LOGIN_TUNING_SCENARIO,
  type LoginTuning,
  loginTuningSchema,
} from '@verax/shared';
import type { PrismaService } from '../common/prisma/prisma.service.js';

/**
 * Os parâmetros do caso de uso de login (`SC-0002`, `@verax/shared` `detection-tuning.ts`) que o motor dos logs do
 * balanceador usa num cliente: os do ajuste ligado, ou o padrão. A linha fora do formato (gravada à mão, ou de uma versão
 * futura) vale como o padrão, em vez de parar a coleta.
 */
export function loginTuningOf(row: { values: unknown; enabled: boolean } | null): LoginTuning {
  if (row === null || !row.enabled) return DEFAULT_LOGIN_TUNING;
  const parsed = loginTuningSchema.safeParse(row.values);
  return parsed.success ? parsed.data : DEFAULT_LOGIN_TUNING;
}

/** Lido do banco a cada passagem do worker: a mudança pelo painel vale na seguinte, sem reiniciar. */
export async function loadLoginTuning(prisma: PrismaService, tenantId: string): Promise<LoginTuning> {
  const row = await prisma.forTenant(tenantId).detectionTuning.findFirst({
    where: { scenarioId: LOGIN_TUNING_SCENARIO },
    select: { values: true, enabled: true },
  });
  return loginTuningOf(row);
}
