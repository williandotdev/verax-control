import type { Prisma } from '../generated/prisma/client.js';

/** O valor de uma coluna `Json` (respostas, mudanças e retrato da revisão), já no formato que o contrato validou. */
export function jsonValue(value: unknown): Prisma.InputJsonValue {
  return value as Prisma.InputJsonValue;
}
