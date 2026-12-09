import {
  DEFAULT_LOGIN_TUNING,
  LOGIN_TUNING_SCENARIO,
  type LoginTuning,
  loginTuningSchema,
  VISITOR_HEADER_PATTERN,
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

/**
 * O cabeçalho de identificação do visitante que a 990406 confere no log do WAF (`weblogs/collect/login-checks.ts`): o
 * gravado no ajuste do caso de uso, com ele ligado. Null: o sinal do cabeçalho está desligado (só a impressão TLS conta).
 * Fora do formato (o banco tem o mesmo CHECK; vale contra a linha gravada à mão), nenhum: o nome entra no texto da
 * consulta (`waf-insights/queries.ts`), e só a forma estrita do cabeçalho em minúsculas chega lá.
 */
export function visitorHeaderOf(
  row: { enabled: boolean; visitorHeader: string | null } | null,
): string | null {
  if (row === null || !row.enabled || row.visitorHeader === null) return null;
  return VISITOR_HEADER_PATTERN.test(row.visitorHeader) ? row.visitorHeader : null;
}

/** Lido na hora da conferência: a mudança pelo painel vale na seguinte. */
export async function loadVisitorHeader(prisma: PrismaService, tenantId: string): Promise<string | null> {
  const row = await prisma.forTenant(tenantId).detectionTuning.findFirst({
    where: { scenarioId: LOGIN_TUNING_SCENARIO },
    select: { enabled: true, visitorHeader: true },
  });
  return visitorHeaderOf(row);
}
