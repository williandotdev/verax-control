import type { ExecutiveAlb, ExecutivePeriodKind } from '@verax/shared';
import { formatCount, plural } from '@/lib/format';
import { ALB_PARTIAL_NOTE, hasAlbTraffic } from './alb-summary';
import { Cards, type DocumentPage, NumberCard } from './document-parts';
import { KIND_WORDS } from './model';

// Com os cartões compactos, o título e o subtítulo, cabem quatro linhas; com o aviso de parcial, três.
const MAX_ROWS = 4;
const MAX_ROWS_PARTIAL = 3;

const compact = new Intl.NumberFormat('pt-BR', { notation: 'compact', maximumFractionDigits: 1 });

/** No cartão, milhões abreviados ("4,5 mi"), que não cabem na largura; o número exato fica no título. */
function cardCount(value: number): string {
  return value >= 1_000_000 ? compact.format(value) : formatCount(value);
}

/** A página do load balancer no PDF: os totais e os endereços fora do padrão (ou os principais, sem nenhum fora). */
export function albPages(kind: ExecutivePeriodKind, alb: ExecutiveAlb | null): DocumentPage[] {
  if (!hasAlbTraffic(alb)) return [];
  const words = KIND_WORDS[kind];
  const outliers = alb.outliers.length > 0;
  const rows = [...(outliers ? alb.outliers : alb.top)]
    .sort((a, b) => b.requests - a.requests)
    .slice(0, alb.partial ? MAX_ROWS_PARTIAL : MAX_ROWS);
  return [
    {
      key: 'load-balancer',
      tone: 'light',
      label: 'Load balancer',
      title: `${plural(alb.totals.requests, 'requisição', 'requisições')} n${words.article} ${words.noun}.`,
      subtitle: outliers
        ? `${plural(alb.totals.outliers, 'endereço fora do padrão', 'endereços fora do padrão')}${
            alb.totals.outliers > rows.length ? `; os ${rows.length} com mais requisições` : ''
          }, com o motivo.`
        : 'Nenhum endereço fora do padrão. Os que mais acessaram:',
      body: (
        <>
          <Cards columns={4} compact>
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
          <table className="exec-table">
            <thead>
              <tr>
                <th scope="col">Endereço</th>
                <th scope="col">País</th>
                <th scope="col">Requisições</th>
                <th scope="col">{outliers ? 'Motivo' : 'Barradas'}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.address}>
                  <td className="exec-mono">{row.address}</td>
                  <td>{row.country === 'ZZ' ? '—' : row.country}</td>
                  <td>{formatCount(row.requests)}</td>
                  {outliers ? (
                    <td className="exec-wrap">{row.reasons[0] ?? '—'}</td>
                  ) : (
                    <td>{formatCount(row.blocked)}</td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {alb.partial && <p className="exec-note">{ALB_PARTIAL_NOTE}</p>}
        </>
      ),
    },
  ];
}
