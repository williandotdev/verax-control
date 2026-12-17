import { ForbiddenException, HttpStatus, Injectable } from '@nestjs/common';
import {
  hasPermission,
  INCIDENT_EXPORT_MAX_REMEDIATIONS,
  INCIDENT_EXPORT_VERSION,
  type IncidentExport,
  type IncidentExportFinding,
} from '@verax/shared';
import type { RequestAuth } from '../common/auth/request-auth.js';
import { ApiError } from '../common/http/api-error.js';
import { FindingsService } from '../findings/findings.service.js';
import { concurrencyLimit } from '../inventory/inventory.js';
import { RemediationService } from '../remediation/remediation.service.js';
import { IncidentGuidanceService } from './incident-guidance.service.js';
import { IncidentHistoryService } from './incident-history.service.js';
import { IncidentsService } from './incidents.service.js';

/**
 * Quantos alertas são detalhados ao mesmo tempo. O detalhe do alerta gravado antes do `alertEvent` lê o evento no indexer:
 * um incidente de 500 alertas não abre 500 consultas de uma vez, nem toma o pool do banco das outras requisições.
 */
export const INCIDENT_EXPORT_CONCURRENCY = 4;

/**
 * A exportação do incidente (`GET /v1/incidents/:id/export`; contrato em `@verax/shared`, `incident-export.ts`): o
 * incidente, o histórico, a orientação, as correções e cada alerta da linha do tempo detalhado como a tela do alerta o
 * mostra. Monta o documento com os services de cada parte, os mesmos das telas, todos pelo escopo do cliente da sessão
 * (`prisma.scoped()`): o incidente de outro cliente dá 404. Só leitura: nada é gravado no banco nem em arquivo, e o
 * documento vai só para quem pediu (a regra de 04/12/2026, sem cópia de log bruto).
 */
@Injectable()
export class IncidentExportService {
  constructor(
    private readonly incidents: IncidentsService,
    private readonly history: IncidentHistoryService,
    private readonly guidance: IncidentGuidanceService,
    private readonly remediation: RemediationService,
    private readonly findings: FindingsService,
  ) {}

  async export(auth: RequestAuth, id: string, now: Date = new Date()): Promise<IncidentExport> {
    // Os alertas detalhados são os da tela do alerta, que pede a leitura dos alertas (hoje, de todos os papéis).
    if (!hasPermission(auth.role, 'findings:read')) throw new ForbiddenException();
    const incident = await this.incidents.get(id);
    const [history, guidance, remediations] = await Promise.all([
      this.history.history(id),
      this.guidance.list([id]),
      // As correções são lidas com a permissão da tela delas (`posture:read`, também de todos os papéis).
      hasPermission(auth.role, 'posture:read')
        ? this.remediation.list(
            auth,
            {
              page: 1,
              pageSize: INCIDENT_EXPORT_MAX_REMEDIATIONS,
              originKind: 'incident',
              originId: id,
            },
            now,
          )
        : null,
    ]);
    const limit = concurrencyLimit(INCIDENT_EXPORT_CONCURRENCY);
    const findings = (
      await Promise.all(incident.findings.map((finding) => limit(() => this.detailed(finding.id, now))))
    ).filter((finding) => finding !== null);
    return {
      version: INCIDENT_EXPORT_VERSION,
      generatedAt: now.toISOString(),
      incident,
      history,
      guidance: guidance.items.find((item) => item.incidentId === id) ?? null,
      remediations: { items: remediations?.items ?? [], total: remediations?.total ?? 0 },
      findings,
      // A linha do tempo do detalhe traz os 500 alertas mais recentes: num incidente maior, os mais antigos ficam de
      // fora, e o documento diz quantos (o PDF avisa). Detalhar milhares de alertas, com o evento de cada um, faria um
      // arquivo de dezenas de MB e uma espera de minutos.
      omittedFindings: Math.max(0, incident.findingCount - findings.length),
    };
  }

  /** Um alerta como a tela dele o mostra; `null` se ele saiu do banco depois da leitura do incidente (o expurgo). */
  private async detailed(id: string, now: Date): Promise<IncidentExportFinding | null> {
    try {
      // Em sequência dentro do alerta: com quatro alertas ao mesmo tempo, são poucas conexões do pool por vez.
      const detail = await this.findings.get(id);
      const evidence = await this.findings.evidence(id);
      const change = await this.findings.change(id, now);
      const assessment = await this.findings.assessment(id);
      return { detail, evidence, change, assessment };
    } catch (error) {
      // O 404 do alerta não vira o 404 da exportação: o painel o leria como a rota que o nó de antes não tem.
      if (error instanceof ApiError && error.getStatus() === Number(HttpStatus.NOT_FOUND)) return null;
      throw error;
    }
  }
}
