import { isTacticCovered, MITRE_TACTICS } from '@verax/shared';
import { TableFrame } from '@/components/data-table';
import { Card } from '@/components/ui/card';
import { ErrorState, LoadingState } from '@/components/states';
import { TACTIC_LABELS } from '@/features/reports/labels';
import { Collapsible } from '@/features/reports/report-table';
import { formatCount, plural } from '@/lib/format';
import { isCoverageUnavailable, useDetectionCoverage } from './coverage-api';

const TACTIC_IDS: ReadonlyMap<string, string> = new Map(
  MITRE_TACTICS.map((tactic) => [tactic.name, tactic.id]),
);

/**
 * A cobertura por tática na faixa do MITRE de Detecções (08/12/2026; antes, a aba MITRE): o que as regras disponíveis
 * sabem detectar neste cliente (os casos de uso do padrão da Verax ativos e as regras exclusivas ligadas), à parte dos
 * alertas que ocorreram no período. O caso que precisa de fonte aparece numa coluna à parte e não conta como cobertura.
 * Não depende do período. A tabela fica atrás de um trecho que abre e fecha, fechado na abertura. No nó de uma versão
 * sem a cobertura (404), a seção não aparece.
 */
export function MitreCoverage() {
  const coverage = useDetectionCoverage(true);
  if (isCoverageUnavailable(coverage.error)) return null;
  return (
    <section aria-labelledby="mitre-cobertura" className="space-y-2">
      {/* Dentro da faixa (o título dela é o h2), um nível abaixo. */}
      <h3 id="mitre-cobertura" className="text-sm font-semibold">
        Cobertura: o que as regras sabem detectar
      </h3>
      {coverage.error ? (
        <ErrorState error={coverage.error} onRetry={() => void coverage.refetch()} />
      ) : !coverage.data ? (
        <LoadingState rows={4} label="Carregando a cobertura" />
      ) : !coverage.data.catalog.available ? (
        <Card>
          <p className="text-sm text-muted-foreground">
            Esta versão do ambiente não trouxe o catálogo dos casos de uso.
          </p>
        </Card>
      ) : (
        // Fechada na abertura (10/12/2026), como a tabela completa das táticas acima: o rótulo já dá o resumo.
        <Collapsible
          label={`Ver a cobertura (${formatCount(coverage.data.mitre.filter(isTacticCovered).length)} de ${MITRE_TACTICS.length} táticas cobertas)`}
        >
          <p className="mb-2 max-w-3xl text-sm text-muted-foreground">
            Não são os alertas que ocorreram (acima): são os casos de uso do padrão da Verax com fonte ligada
            e as regras exclusivas deste cliente que rodam nos dados dele, por tática. Os que precisam de
            fonte ficam à parte e não contam. Não depende do período.
          </p>
          <TableFrame label="Tabela: cobertura de detecção por tática" className="rounded-field border">
            <table className="w-full text-sm">
              <caption className="sr-only">Cobertura de detecção por tática do MITRE ATT&CK</caption>
              <thead className="text-left text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Tática
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    Ativos
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    Precisam de fonte
                  </th>
                  <th scope="col" className="px-3 py-2 text-right font-medium">
                    Regras exclusivas
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Técnicas cobertas
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {coverage.data.mitre.map((tactic) => (
                  <tr
                    key={tactic.tactic}
                    className={isTacticCovered(tactic) ? undefined : 'text-muted-foreground'}
                  >
                    <th scope="row" className="px-3 py-2 text-left font-normal whitespace-nowrap">
                      {TACTIC_IDS.get(tactic.tactic)} · {TACTIC_LABELS[tactic.tactic] ?? tactic.tactic}
                    </th>
                    <td className="px-3 py-2 text-right tabular-nums">{formatCount(tactic.active)}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{formatCount(tactic.needsSource)}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{formatCount(tactic.customRules)}</td>
                    <td className="px-3 py-2">
                      {tactic.techniques.length === 0 ? (
                        isTacticCovered(tactic) ? (
                          <span className="text-muted-foreground">sem técnica mapeada</span>
                        ) : tactic.needsSource > 0 ? (
                          'nenhuma: falta fonte'
                        ) : (
                          'nenhuma regra'
                        )
                      ) : (
                        <span className="font-mono text-xs">{tactic.techniques.join(', ')}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="border-t border-border px-3 py-2 text-xs text-muted-foreground">
              {plural(
                coverage.data.mitre.filter(isTacticCovered).length,
                'tática coberta',
                'táticas cobertas',
              )}{' '}
              de {MITRE_TACTICS.length}, por um caso de uso ativo ou uma regra exclusiva ligada. Um caso de
              uso entra em todas as táticas das técnicas dele.
            </p>
          </TableFrame>
        </Collapsible>
      )}
    </section>
  );
}
