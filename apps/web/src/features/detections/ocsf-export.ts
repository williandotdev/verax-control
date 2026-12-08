import {
  type HistoryPeriod,
  historyPeriodStart,
  OCSF_CLASSES,
  OCSF_EXPORT_CONTENT_TYPE,
  OCSF_EXPORT_MAX_RECORDS,
  OCSF_EXPORT_PAGE,
  OCSF_NEXT_CURSOR_HEADER,
  OCSF_TOTAL_HEADER,
  OCSF_VERSION,
  type OcsfExportType,
} from '@verax/shared';
import { z } from 'zod';
import { api } from '@/lib/api';
import { UnexpectedResponseError } from '@/lib/api-client';

/** O intervalo da exportação: o da tela (o intervalo personalizado ou o período, que termina agora). */
export type OcsfExportRange = { from: string; to: string } | { period: HistoryPeriod };

export interface OcsfExportResult {
  /** O arquivo: um registro OCSF por linha (JSON Lines). */
  text: string;
  rows: number;
  total: number;
}

/**
 * O mínimo que o painel confere em cada linha antes de pôr no arquivo (regra 6): um objeto JSON de uma das classes que a
 * API emite, na versão dela. O resto do registro é do contrato do OCSF e vai para o arquivo como veio.
 */
const ocsfLineSchema = z.looseObject({
  class_uid: z.literal(Object.values(OCSF_CLASSES).map((cls) => cls.uid)),
  metadata: z.looseObject({ version: z.literal(OCSF_VERSION) }),
});

/** As pontas do intervalo, em ISO com `Z`, como a API pede. */
export function ocsfExportWindow(
  range: OcsfExportRange,
  now: Date = new Date(),
): { from: string; to: string } {
  if ('from' in range) return range;
  return { from: historyPeriodStart(range.period, now).toISOString(), to: now.toISOString() };
}

/**
 * Exporta em OCSF (`GET /v1/export/ocsf`) os alertas ou os incidentes do intervalo, página a página (o teto de cada tipo),
 * até `OCSF_EXPORT_MAX_RECORDS` registros: passou disso, a pessoa escolhe um intervalo menor. Leva só o intervalo, não os
 * outros filtros da tela: a exportação é para o SIEM do cliente, que filtra do lado dele.
 */
export async function exportOcsf(
  type: OcsfExportType,
  range: OcsfExportRange,
  now: Date = new Date(),
): Promise<OcsfExportResult> {
  const window = ocsfExportWindow(range, now);
  const lines: string[] = [];
  let total = 0;
  let cursor: string | null = null;
  do {
    const search = new URLSearchParams({
      type,
      from: window.from,
      to: window.to,
      limit: String(OCSF_EXPORT_PAGE[type].max),
      ...(cursor !== null && { cursor }),
    });
    const { text, headers } = await api.getText(
      `/v1/export/ocsf?${search.toString()}`,
      OCSF_EXPORT_CONTENT_TYPE,
    );
    if (cursor === null) total = Number(headers.get(OCSF_TOTAL_HEADER) ?? '0');
    for (const line of text.split('\n')) {
      if (line === '') continue;
      if (!ocsfLineSchema.safeParse(parseJson(line)).success) throw new UnexpectedResponseError();
      lines.push(line);
    }
    cursor = headers.get(OCSF_NEXT_CURSOR_HEADER);
  } while (cursor !== null && lines.length < OCSF_EXPORT_MAX_RECORDS);
  const kept = lines.slice(0, OCSF_EXPORT_MAX_RECORDS);
  return {
    text: kept.map((line) => `${line}\n`).join(''),
    rows: kept.length,
    total: Math.max(total, kept.length),
  };
}

function parseJson(line: string): unknown {
  try {
    return JSON.parse(line) as unknown;
  } catch {
    return undefined;
  }
}

/** Baixa o arquivo JSON Lines no navegador, sem passar por servidor. */
export function downloadJsonLines(filename: string, content: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: OCSF_EXPORT_CONTENT_TYPE }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
