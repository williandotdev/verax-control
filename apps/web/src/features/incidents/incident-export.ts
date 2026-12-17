import { type IncidentExport, incidentExportSchema } from '@verax/shared';
import { incidentTitle } from '@/features/incidents/narrative';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * A exportação do incidente (`GET /v1/incidents/:id/export`, 17/12/2026; contrato em `@verax/shared`,
 * `incident-export.ts`): o documento inteiro, validado pelo schema estrito antes de virar PDF ou arquivo.
 */
export function fetchIncidentExport(id: string): Promise<IncidentExport> {
  return api.get(`/v1/incidents/${encodeURIComponent(id)}/export`, incidentExportSchema);
}

/** O nó ainda não tem a exportação (rota nova): 404, como o histórico de antes. */
export function exportMissing(error: unknown): boolean {
  return error instanceof ApiRequestError && error.status === 404;
}

/** O dia (`AAAA-MM-DD`) no horário de Brasília, o fuso do produto. */
function brasiliaDay(at: string): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Sao_Paulo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date(at));
}

/** O título em minúsculas, sem acento e só com letras, números e hífen, até `max` caracteres. */
function slug(text: string, max: number): string {
  return text
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .slice(0, max)
    .replace(/^-+|-+$/g, '');
}

/**
 * O nome do arquivo, sem a extensão: o título curto, o começo do ID e o dia da exportação
 * (`incidente-ataque-a-partir-do-ip-203-0-113-10-018f2c1e-2026-12-17`). O PDF sai com ele pelo título da página.
 */
export function incidentExportFileName(exported: IncidentExport): string {
  const title = slug(incidentTitle(exported.incident), 48);
  return ['incidente', title, exported.incident.id.slice(0, 8), brasiliaDay(exported.generatedAt)]
    .filter(Boolean)
    .join('-');
}

/** Baixa o documento como `.json` no navegador, sem passar por servidor. */
export function downloadIncidentJson(exported: IncidentExport): void {
  const content = `${JSON.stringify(exported, null, 2)}\n`;
  const url = URL.createObjectURL(new Blob([content], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `${incidentExportFileName(exported)}.json`;
  link.click();
  URL.revokeObjectURL(url);
}
