import type { ExecutiveAlb } from '@verax/shared';
import { StatTile } from '@/components/charts/stat-tile';
import { formatCount, plural } from '@/lib/format';
import { BarList, type BarSeries } from './bar-list';
import { ALB_PARTIAL_NOTE, albAddressRows, albRouteRows, hasAlbTraffic, sortedOutliers } from './alb-summary';
import { ReportSection } from './report-section';

/** As requisições de cada barra, com a parte barrada pelo WAF em destaque. */
const REQUEST_SERIES: readonly BarSeries[] = [
  { key: 'allowed', label: 'Liberadas', tone: 'soft' },
  { key: 'blocked', label: 'Barradas pelo WAF', tone: 'strong' },
];
const BLOCKED_SERIES: readonly BarSeries[] = [{ key: 'blocked', label: 'Barradas pelo WAF', tone: 'strong' }];

/** O endereço em mono e o país, quando há. */
function AddressLabel({ address, country }: { address: string; country: string }) {
  return (
    <>
      <span className="font-mono">{address}</span>
      {country !== 'ZZ' && <span className="text-muted-foreground"> · {country}</span>}
    </>
  );
}

/**
 * O load balancer na tela (08/12/2026, em gráficos): os totais e os top 10 em barras: os endereços com mais requisições,
 * os fora do padrão (com o motivo) e, no nó que já as manda, as rotas mais pedidas e as mais barradas pelo WAF.
 */
export function AlbSection({ alb }: { alb: ExecutiveAlb | null }) {
  if (alb === null) return null;
  const outliers = sortedOutliers(alb);
  return (
    <ReportSection id="executivo-load-balancer" title="Load balancer">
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
          <div className="grid gap-x-8 gap-y-6 lg:grid-cols-2">
            <BarList
              title={
                alb.top.length === 1
                  ? 'O endereço com mais requisições'
                  : `Os ${alb.top.length} endereços com mais requisições`
              }
              series={REQUEST_SERIES}
              rows={albAddressRows(alb.top).map((row, index) => ({
                ...row,
                label: <AddressLabel address={row.address} country={row.country} />,
                detail: alb.top[index]?.outlier ? 'Fora do padrão' : undefined,
              }))}
            />
            <BarList
              title={
                outliers.length === 1
                  ? 'O endereço fora do padrão'
                  : outliers.length > 1
                    ? `Os ${outliers.length} fora do padrão`
                    : 'Fora do padrão'
              }
              series={REQUEST_SERIES}
              empty="Nenhum endereço fora do padrão no período."
              rows={albAddressRows(outliers).map((row, index) => ({
                ...row,
                label: <AddressLabel address={row.address} country={row.country} />,
                detail: outliers[index]?.reasons[0],
              }))}
            />
            {alb.routes && (
              <BarList
                title={
                  alb.routes.length === 1
                    ? 'A rota mais pedida'
                    : `As ${alb.routes.length} rotas mais pedidas`
                }
                series={REQUEST_SERIES}
                empty="Nenhuma rota no período."
                rows={albRouteRows(alb.routes).map((row) => ({
                  ...row,
                  label: <span className="font-mono">{row.name}</span>,
                }))}
              />
            )}
            {alb.blockedRoutes && (
              <BarList
                title={
                  alb.blockedRoutes.length === 1
                    ? 'A rota mais barrada pelo WAF'
                    : alb.blockedRoutes.length > 1
                      ? `As ${alb.blockedRoutes.length} rotas mais barradas pelo WAF`
                      : 'Rotas barradas pelo WAF'
                }
                series={BLOCKED_SERIES}
                empty="Nenhuma requisição barrada pelo WAF no período."
                rows={alb.blockedRoutes.map((route) => ({
                  key: route.path,
                  name: route.path,
                  label: <span className="font-mono">{route.path}</span>,
                  values: [route.blocked],
                  detail: `De ${plural(route.requests, 'requisição', 'requisições')}`,
                }))}
              />
            )}
          </div>
        </>
      ) : (
        <p className="text-sm text-muted-foreground">Nenhuma requisição no período.</p>
      )}
    </ReportSection>
  );
}
