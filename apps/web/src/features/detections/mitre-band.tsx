import type { MitreReport, MitreTactic } from '@verax/shared';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { useId } from 'react';
import { Button } from '@/components/ui/button';
import { MitreCoverage } from '@/features/detection-coverage/mitre-coverage';
import { MitreReportView } from '@/features/reports/report-views';
import { type ReportRange, useReport } from '@/features/reports/reports-api';
import { rankedTactics, tacticShares } from '@/features/reports/tactic-share';

interface MitreBandProps {
  /**
   * Aberta ou recolhida (`useMitreBandPreference`, na página): a faixa muda de lugar quando o radar vai para o lado da lista,
   * e a escolha não pode se perder com isso.
   */
  expanded: boolean;
  onExpandedChange: (expanded: boolean) => void;
  /** A janela do filtro da lista (sem filtro, os últimos 30 dias). */
  range: ReportRange;
  /** O período ainda não está decidido (o plano): nada é pedido. */
  waiting: boolean;
  /** Para onde leva o clique numa tática: a lista, filtrada por ela. */
  tacticHref: (tactic: MitreTactic) => string;
}

/** Recolhida: as táticas com alertas e a mais vista, numa linha. */
function mitreCompactLine(report: MitreReport): string {
  const ranked = rankedTactics(tacticShares(report.tactics));
  const top = ranked[0];
  if (top === undefined) return 'nenhuma tática com alertas no período';
  return `${ranked.length} de ${report.tactics.length} táticas com alertas · mais vista: ${top.label}`;
}

/**
 * O MITRE ATT&CK, a terceira faixa da tela Detecções (pedido do responsável de 08/12/2026: 1 Mapa, 2 Radar, 3 MITRE; antes,
 * uma aba ao lado de "Lista"): as 14 táticas no período da lista, com o clique numa tática filtrando a lista, e a cobertura
 * das regras. Recolhível, como as outras duas; a escolha fica neste navegador, por pessoa (sem escolha, começa recolhida abaixo de 1280 px).
 */
export function MitreBand({ expanded, onExpandedChange, range, waiting, tacticHref }: MitreBandProps) {
  // O mesmo pedido da análise aberta (a mesma chave): recolhida, ele dá a linha do resumo.
  const report = useReport('mitre', range, !waiting);
  const titleId = useId();
  const contentId = useId();
  const compact = report.data ? mitreCompactLine(report.data) : null;
  return (
    <section aria-labelledby={titleId} data-tour="deteccoes-mitre" className="glass min-w-0 rounded-panel">
      <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-3">
        <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 id={titleId} className="text-base font-semibold">
            MITRE ATT&CK
          </h2>
          {!expanded && compact !== null && <p className="text-sm text-muted-foreground">{compact}</p>}
        </div>
        <Button
          variant="ghost"
          size="sm"
          className="max-md:min-h-11"
          aria-expanded={expanded}
          aria-controls={contentId}
          onClick={() => onExpandedChange(!expanded)}
        >
          {expanded ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}
          {expanded ? 'Recolher' : 'Mostrar'}
          <span className="sr-only"> o MITRE ATT&CK</span>
        </Button>
      </header>
      {/* Menos margem de lado no celular: a 320 px, somada à do quadro do gráfico, os percentuais dos anéis se encostavam. */}
      <div id={contentId} hidden={!expanded} className="space-y-6 border-t px-2 py-4 sm:p-4">
        {expanded && !waiting && (
          <>
            <MitreReportView range={range} tacticHref={tacticHref} />
            {/* A cobertura (o que as regras sabem detectar), à parte dos alertas que ocorreram no período. */}
            <MitreCoverage />
          </>
        )}
      </div>
    </section>
  );
}
