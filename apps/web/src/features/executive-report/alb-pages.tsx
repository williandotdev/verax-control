import type { ExecutiveAlb, ExecutivePeriodKind } from '@verax/shared';
import { formatCount, plural } from '@/lib/format';
import { ALB_PARTIAL_NOTE, hasAlbTraffic } from './alb-summary';
import { Cards, type DocumentPage, NumberCard } from './document-parts';
import { KIND_WORDS } from './model';

const MAX_ROWS = 6;

/** A página do load balancer no PDF: os totais e os endereços fora do padrão (ou os principais, sem nenhum fora). */
export function albPages(kind: ExecutivePeriodKind, alb: ExecutiveAlb | null): DocumentPage[] {
  if (!hasAlbTraffic(alb)) return [];
  const words = KIND_WORDS[kind];
  const outliers = alb.outliers.length > 0;
  const rows = (outliers ? alb.outliers : alb.top).slice(0, MAX_ROWS);
  return [
    {
      key: 'load-balancer',
      tone: 'light',
      label: 'Load balancer',
      title: `${plural(alb.totals.requests, 'requisição', 'requisições')} n${words.article} ${words.noun}.`,
      subtitle: outliers
        ? `${plural(alb.totals.outliers, 'endereço fora do padrão', 'endereços fora do padrão')}, com o motivo.`
        : 'Nenhum endereço fora do padrão. Os que mais acessaram:',
      body: (
        <>
          <Cards columns={4}>
            <NumberCard
              label="Requisições"
              value={formatCount(alb.totals.requests)}
              caption="Em todos os balanceadores"
            />
            <NumberCard label="Barradas" value={formatCount(alb.totals.blocked)} caption="Pelo WAF" />
            <NumberCard
              label="Endereços"
              value={formatCount(alb.totals.addresses)}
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
