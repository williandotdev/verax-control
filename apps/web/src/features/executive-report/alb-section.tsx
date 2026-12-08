import type { ExecutiveAlb } from '@verax/shared';
import { StatTile } from '@/components/charts/stat-tile';
import { formatCount } from '@/lib/format';
import { ALB_PARTIAL_NOTE, hasAlbTraffic } from './alb-summary';
import { ReportSection } from './report-section';

/** O load balancer na tela: os totais, os principais endereços e os fora do padrão com o motivo. */
export function AlbSection({ alb }: { alb: ExecutiveAlb | null }) {
  if (alb === null) return null;
  return (
    <ReportSection
      id="executivo-load-balancer"
      title="Load balancer"
      description="O tráfego do ALB no período: os endereços que mais acessaram e os fora do padrão, com o motivo."
    >
      {alb.partial && <p className="text-sm text-muted-foreground">{ALB_PARTIAL_NOTE}</p>}
      {hasAlbTraffic(alb) ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatTile
              label="Requisições"
              value={formatCount(alb.totals.requests)}
              detail={alb.proxyRequests ? `${formatCount(alb.proxyRequests)} por CDN ou proxy` : undefined}
            />
            <StatTile label="Barradas pelo WAF" value={formatCount(alb.totals.blocked)} />
            <StatTile label="Endereços" value={formatCount(alb.totals.addresses)} />
            <StatTile label="Fora do padrão" value={formatCount(alb.totals.outliers)} />
          </div>
          {alb.outliers.length > 0 && (
            <ul className="space-y-1 text-sm" aria-label="Endereços fora do padrão">
              {alb.outliers.map((row) => (
                <li key={row.address} className="border-t py-2">
                  <p>
                    <span className="font-mono break-all">{row.address}</span>{' '}
                    <span className="text-muted-foreground">
                      {row.country === 'ZZ' ? '' : `${row.country}, `}
                      {formatCount(row.requests)} requisições, nota {row.score}
                    </span>
                  </p>
                  <p className="text-xs text-muted-foreground">{row.reasons.join('; ')}</p>
                </li>
              ))}
            </ul>
          )}
          <div className="overflow-x-auto">
            <table className="w-full min-w-[28rem] text-sm">
              <caption className="mb-2 text-left text-sm font-medium text-muted-foreground">
                Os que mais acessaram
              </caption>
              <thead>
                <tr className="text-left text-xs text-muted-foreground">
                  <th scope="col" className="py-1 pr-3 font-medium">
                    Endereço
                  </th>
                  <th scope="col" className="py-1 pr-3 font-medium">
                    País
                  </th>
                  <th scope="col" className="py-1 pr-3 text-right font-medium">
                    Requisições
                  </th>
                  <th scope="col" className="py-1 text-right font-medium">
                    Barradas
                  </th>
                </tr>
              </thead>
              <tbody>
                {alb.top.map((row) => (
                  <tr key={row.address} className="border-t">
                    <td className="py-1.5 pr-3 font-mono">
                      {row.address}
                      {row.outlier && (
                        <span className="ml-2 font-sans text-xs text-muted-foreground">fora do padrão</span>
                      )}
                    </td>
                    <td className="py-1.5 pr-3">{row.country === 'ZZ' ? '—' : row.country}</td>
                    <td className="py-1.5 pr-3 text-right tabular-nums">{formatCount(row.requests)}</td>
                    <td className="py-1.5 text-right tabular-nums">{formatCount(row.blocked)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : (
        <p className="text-sm text-muted-foreground">Nenhuma requisição no período.</p>
      )}
    </ReportSection>
  );
}
