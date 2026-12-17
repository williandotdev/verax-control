import {
  explainFinding,
  extractFindingChange,
  type FindingChange,
  type FindingChangeContext,
  type FindingDetail,
  type FindingExplanation,
} from '@verax/shared';

/** O `data.aws` do alerta do Wazuh guardado no indexer (o evento bruto do detalhe). */
function rawAws(finding: FindingDetail): unknown {
  const data = finding.rawEvent?.['data'];
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return undefined;
  return Object.getOwnPropertyDescriptor(data, 'aws')?.value;
}

/**
 * "O que aconteceu" de um alerta (`explainFinding`), com a alteração da API (`GET /v1/findings/:id/change`) ou, sem ela
 * (`null`: o nó de antes, ou o alerta gravado antes dela), a do evento bruto do próprio detalhe. A mesma na tela do alerta
 * e no PDF da exportação do incidente.
 */
export function findingExplanationOf(
  finding: FindingDetail,
  context: FindingChangeContext | null,
): FindingExplanation | null {
  const stored = context?.change ?? null;
  const fromRaw: FindingChange | null = stored === null ? extractFindingChange(rawAws(finding)) : null;
  return explainFinding({
    finding,
    change: stored ?? fromRaw,
    previous: stored === null ? null : (context?.previous ?? null),
    repeats: context?.repeats ?? null,
    basis: stored !== null ? 'stored' : fromRaw !== null ? 'raw_event' : 'fields',
  });
}
