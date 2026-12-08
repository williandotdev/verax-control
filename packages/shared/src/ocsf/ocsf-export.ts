import { z } from 'zod';
import { checkCustomRange, customRangeShape } from '../history.js';

/**
 * `GET /v1/export/ocsf`: os alertas (com as vulnerabilidades) ou os incidentes do cliente da sessão, em OCSF, um registro
 * por linha (JSON Lines). Paginado por cursor: a resposta traz o cursor da página seguinte no header `X-Next-Cursor` (sem
 * ele, acabou) e, na primeira página, o total no `X-Total-Count`.
 *
 * - `type`: `findings` (Detection e Vulnerability Finding) ou `incidents` (Incident Finding).
 * - `from`/`to`: o intervalo, em ISO com `Z`, as duas pontas juntas, no máximo 365 dias e dentro do histórico do plano.
 *   Sem eles, os últimos `OCSF_EXPORT_DEFAULT_DAYS` dias. No alerta, vale a data do evento; no incidente, a atividade
 *   que cruza o intervalo (como na tela Detecções).
 * - `limit`: itens por página, até o teto do tipo (`OCSF_EXPORT_PAGE`).
 * - `cursor`: o que veio no `X-Next-Cursor` da página anterior.
 */

export const OCSF_EXPORT_TYPES = ['findings', 'incidents'] as const;
export type OcsfExportType = (typeof OCSF_EXPORT_TYPES)[number];

/** Itens por página, o padrão e o teto de cada tipo (o incidente leva até `OCSF_INCIDENT_MAX_FINDINGS` alertas dentro). */
export const OCSF_EXPORT_PAGE = {
  findings: { default: 500, max: 1_000 },
  incidents: { default: 100, max: 200 },
} as const satisfies Record<OcsfExportType, { default: number; max: number }>;

/** Os alertas de cada incidente dentro do registro (`finding_info_list`); o total vai em `unmapped.finding_count`. */
export const OCSF_INCIDENT_MAX_FINDINGS = 100;

/** Sem intervalo, a exportação leva os últimos 30 dias (todo plano guarda ao menos isso). */
export const OCSF_EXPORT_DEFAULT_DAYS = 30;

/**
 * O teto de registros de uma exportação pelo painel (o arquivo é montado no navegador): passou disso, o painel avisa e pede
 * um intervalo menor. Quem lê pela API segue o cursor até o fim.
 */
export const OCSF_EXPORT_MAX_RECORDS = 10_000;

/** O tipo da resposta: JSON Lines (um registro OCSF por linha, cada linha um JSON). */
export const OCSF_EXPORT_CONTENT_TYPE = 'application/x-ndjson';

/** O cursor da página seguinte (ausente na última). */
export const OCSF_NEXT_CURSOR_HEADER = 'X-Next-Cursor';

/** O total de itens do intervalo, só na primeira página (sem cursor). */
export const OCSF_TOTAL_HEADER = 'X-Total-Count';

/** O cursor é opaco para quem chama: base64url, sem padding. */
export const ocsfExportCursorSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{8,200}$/, { error: 'cursor inválido' });

export const ocsfExportQuerySchema = z
  .strictObject({
    type: z.enum(OCSF_EXPORT_TYPES),
    ...customRangeShape,
    cursor: ocsfExportCursorSchema.optional(),
    limit: z.coerce.number().int().min(1).max(OCSF_EXPORT_PAGE.findings.max).optional(),
  })
  .superRefine((value, ctx) => {
    checkCustomRange(value, ctx);
    const max = OCSF_EXPORT_PAGE[value.type].max;
    if (value.limit !== undefined && value.limit > max) {
      ctx.addIssue({ code: 'custom', message: `no máximo ${max} itens por página`, path: ['limit'] });
    }
  });
export type OcsfExportQuery = z.infer<typeof ocsfExportQuerySchema>;
