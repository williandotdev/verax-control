import { z } from 'zod';
import { findingChangeContextSchema } from './finding-change.js';
import { findingEvidenceSchema } from './finding-evidence.js';
import { findingAssessmentSchema } from './finding-triage.js';
import { findingDetailSchema } from './findings.js';
import { incidentGuidanceItemSchema } from './incident-guidance.js';
import { incidentHistorySchema } from './incident-history.js';
import { incidentDetailSchema } from './incidents.js';
import { MAX_PAGE_SIZE } from './pagination.js';
import { remediationActionSchema } from './remediation.js';

/**
 * Exportação do incidente (17/12/2026): `GET /v1/incidents/:id/export`, tudo o que o nó sabe de um incidente do cliente
 * da sessão num documento só, para o "Exportar PDF" e o "Exportar JSON" no fim do detalhe. Não é cópia de log bruto: a
 * rota só lê o que o nó já mostra nas telas (o incidente, o histórico, a orientação, as correções e o detalhe de cada
 * alerta, com o evento reduzido e mascarado que o detalhe do alerta já mostra) e não grava nada.
 *
 * Rota à parte do detalhe: os contratos do detalhe são estritos, e um campo novo neles derrubaria a tela de um painel de
 * antes. O painel novo num nó de antes recebe 404 e avisa que a exportação chega com a atualização do servidor.
 *
 * Mudança de forma é outra `version`.
 */

export const INCIDENT_EXPORT_VERSION = 1;

/** Quantas correções ligadas ao incidente vêm (uma página do maior tamanho); o total vem à parte. */
export const INCIDENT_EXPORT_MAX_REMEDIATIONS = MAX_PAGE_SIZE;

/**
 * Um alerta do incidente, detalhado como a tela do alerta o mostra: o detalhe (com o evento reduzido e mascarado e os
 * comentários), a evidência própria (os ataques web do ALB e do log do WAF), o que mudou no evento (a base de "O que
 * aconteceu") e a avaliação (a severidade ajustada e os motivos, o motivo do fechamento e a reputação do IP).
 */
export const incidentExportFindingSchema = z.strictObject({
  detail: findingDetailSchema,
  evidence: findingEvidenceSchema,
  change: findingChangeContextSchema,
  assessment: findingAssessmentSchema,
});
export type IncidentExportFinding = z.infer<typeof incidentExportFindingSchema>;

export const incidentExportSchema = z
  .strictObject({
    version: z.literal(INCIDENT_EXPORT_VERSION),
    generatedAt: z.iso.datetime(),
    /** O incidente como o detalhe o mostra, com a linha do tempo resumida dos alertas. */
    incident: incidentDetailSchema,
    /** O histórico (com os comentários) e, no resolvido, a conclusão (`history.resolution`). */
    history: incidentHistorySchema,
    /** O prazo e a orientação da Verax, no incidente que ficou crítico; `null` no que nunca teve prazo. */
    guidance: incidentGuidanceItemSchema.nullable(),
    /** As correções criadas a partir do incidente, da mais prioritária para a menos. */
    remediations: z.strictObject({
      items: z.array(remediationActionSchema).max(INCIDENT_EXPORT_MAX_REMEDIATIONS),
      total: z.number().int().min(0),
    }),
    /**
     * Cada alerta da linha do tempo, detalhado, na mesma ordem (do mais antigo ao mais recente). O alerta que saiu do
     * banco entre a leitura do incidente e a dele (o expurgo) fica de fora.
     */
    findings: z.array(incidentExportFindingSchema).max(500),
    /**
     * Os alertas do incidente que não vieram detalhados (`findingCount` menos os de `findings`): os mais antigos, quando
     * o incidente passa dos 500 da linha do tempo, e os que saíram do servidor durante a exportação. Com zero, o
     * documento tem todos.
     */
    omittedFindings: z.number().int().min(0),
  })
  .superRefine((value, context) => {
    // Coerência do documento, não decisão de acesso: a orientação tem de ser do próprio incidente exportado.
    // nosemgrep: ajinabraham.njsscan.generic.logic_bypass.node_logic_bypass
    if (value.guidance !== null && value.guidance.incidentId !== value.incident.id) {
      context.addIssue({ code: 'custom', message: 'orientação de outro incidente', path: ['guidance'] });
    }
    if (value.remediations.total < value.remediations.items.length) {
      context.addIssue({ code: 'custom', message: 'total menor que as correções', path: ['remediations'] });
    }
    // Os alertas detalhados são os da linha do tempo, na ordem dela, sem repetir (pode faltar o que foi expurgado).
    const order = new Map(value.incident.findings.map((finding, index) => [finding.id, index]));
    let last = -1;
    for (const [index, finding] of value.findings.entries()) {
      const position = order.get(finding.detail.id);
      if (position === undefined || position <= last) {
        context.addIssue({
          code: 'custom',
          message: 'alerta fora da linha do tempo do incidente',
          path: ['findings', index],
        });
        return;
      }
      last = position;
    }
  });
export type IncidentExport = z.infer<typeof incidentExportSchema>;
