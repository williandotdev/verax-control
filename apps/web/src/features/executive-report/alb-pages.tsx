import type { ExecutiveAlb, ExecutivePeriodKind } from '@verax/shared';
import { formatCount, plural } from '@/lib/format';
import {
  ALB_PARTIAL_SHORT,
  albAddressRows,
  albRouteRows,
  hasAlbTraffic,
  sortedOutliers,
} from './alb-summary';
import { RankChart, type RankColumns } from './document-charts';
import { Cards, ChartCard, type DocumentPage, NumberCard } from './document-parts';
import { KIND_WORDS } from './model';

const compact = new Intl.NumberFormat('pt-BR', { notation: 'compact', maximumFractionDigits: 1 });

/** No cartão, milhões abreviados ("4,5 mi"), que não cabem na largura; o número exato fica no título. */
function cardCount(value: number): string {
  return value >= 1_000_000 ? compact.format(value) : formatCount(value);
}

/** As requisições: liberadas (azul) e a parte barrada pelo WAF (escura). */
const REQUEST_TONES = ['main', 'ink'] as const;
const REQUEST_LEGEND = [
  { tone: 'main', label: 'Liberadas' },
  { tone: 'ink', label: 'Barradas pelo WAF' },
];

/** O gráfico dos endereços ao lado dos cartões; o dos fora do padrão e o das rotas, na largura toda ou em dupla. */
const ADDRESS_COLUMNS: RankColumns = { label: 150, track: 250, value: 78 };
const OUTLIER_COLUMNS: RankColumns = { label: 170, track: 230, value: 78, note: 270 };
const ROUTE_COLUMNS: RankColumns = { label: 190, track: 180, value: 80 };

const withCountry = (address: string, country: string) =>
  country === 'ZZ' ? address : `${address} · ${country}`;

/**
 * As páginas do load balancer no PDF (08/12/2026, em gráficos, com os top 10): os totais com os 10 endereços de mais
 * requisições; os fora do padrão, com o motivo; e as rotas mais pedidas e mais barradas pelo WAF (no nó que já as manda).
 * Página sem dado não entra.
 */
export function albPages(kind: ExecutivePeriodKind, alb: ExecutiveAlb | null): DocumentPage[] {
  if (!hasAlbTraffic(alb)) return [];
  const words = KIND_WORDS[kind];
  const pages: DocumentPage[] = [];
  // O aviso de parcial vai só na primeira página da seção, curto (o subtítulo cabe numa linha).

  pages.push({
    key: 'load-balancer',
    tone: 'light',
    label: 'Load balancer',
    title: `${plural(alb.totals.requests, 'requisição', 'requisições')} n${words.article} ${words.noun}.`,
    subtitle: alb.partial
      ? `Os ${alb.top.length} endereços com mais requisições. ${ALB_PARTIAL_SHORT}`
      : `Os ${alb.top.length} endereços com mais requisições, com a parte barrada pelo WAF.`,
    body: (
      <div className="exec-split">
        <ChartCard title="Endereços com mais requisições" legend={REQUEST_LEGEND}>
          <RankChart
            mono
            columns={ADDRESS_COLUMNS}
            tones={REQUEST_TONES}
            rows={albAddressRows(alb.top).map((row) => ({
              ...row,
              label: withCountry(row.address, row.country),
            }))}
          />
        </ChartCard>
        <Cards columns={2} compact>
          <NumberCard
            label="Requisições"
            value={cardCount(alb.totals.requests)}
            caption="Em todos os balanceadores"
          />
          <NumberCard label="Barradas" value={cardCount(alb.totals.blocked)} caption="Pelo WAF" />
          <NumberCard
            label="Endereços"
            value={cardCount(alb.totals.addresses)}
            caption="Distintos no período"
          />
          <NumberCard
            label="Fora do padrão"
            value={formatCount(alb.totals.outliers)}
            caption="Com sinal forte de abuso"
          />
        </Cards>
      </div>
    ),
  });

  const outliers = sortedOutliers(alb);
  if (outliers.length > 0) {
    pages.push({
      key: 'load-balancer-fora-do-padrao',
      tone: 'light',
      label: 'Load balancer · fora do padrão',
      title: `${plural(alb.totals.outliers, 'endereço fora do padrão', 'endereços fora do padrão')}.`,
      subtitle: `${
        alb.totals.outliers > outliers.length
          ? `Os ${outliers.length} com mais requisições`
          : 'Por requisições'
      }, com o motivo principal.`,
      body: (
        <ChartCard title="Fora do padrão" legend={REQUEST_LEGEND}>
          <RankChart
            mono
            columns={OUTLIER_COLUMNS}
            tones={REQUEST_TONES}
            rows={albAddressRows(outliers).map((row, index) => ({
              ...row,
              label: withCountry(row.address, row.country),
              note: outliers[index]?.reasons[0],
            }))}
          />
        </ChartCard>
      ),
    });
  }

  const routes = alb.routes ?? [];
  const blocked = alb.blockedRoutes ?? [];
  if (routes.length > 0) {
    pages.push({
      key: 'load-balancer-rotas',
      tone: 'light',
      label: 'Load balancer · rotas',
      title: 'As rotas do período.',
      subtitle: `${
        blocked.length > 0
          ? `As ${routes.length} mais pedidas e as ${blocked.length} mais barradas pelo WAF.`
          : `As ${routes.length} mais pedidas; nenhuma requisição barrada pelo WAF.`
      }`,
      body: (
        <div className="exec-pair">
          <ChartCard title="Mais pedidas" legend={REQUEST_LEGEND}>
            <RankChart
              columns={ROUTE_COLUMNS}
              tones={REQUEST_TONES}
              rows={albRouteRows(routes).map((row) => ({ ...row, label: row.name }))}
            />
          </ChartCard>
          {blocked.length > 0 && (
            <ChartCard title="Mais barradas pelo WAF">
              <RankChart
                columns={ROUTE_COLUMNS}
                tones={['ink']}
                rows={blocked.map((route) => ({
                  key: route.path,
                  label: route.path,
                  values: [route.blocked],
                }))}
              />
            </ChartCard>
          )}
        </div>
      ),
    });
  }

  return pages;
}
