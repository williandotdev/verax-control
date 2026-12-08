import {
  type FindingDetail,
  type FindingWafEvidence,
  type FindingWebEvidence,
  RAW_EVENT_RETENTION_DAYS,
  WAF_INSIGHTS_USD_PER_GB_SCANNED,
} from '@verax/shared';
import { Copy } from 'lucide-react';
import { Fragment, type ReactNode, useId, useState } from 'react';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import {
  clientClassText,
  EVIDENCE_COUNTERS,
  evidenceNoteText,
  probeFamilyText,
  routeText,
  statusText,
  uaFamilyText,
} from '@/features/web-attacks/evidence-labels';
import { webRuleText } from '@/features/web-attacks/web-logs-labels';
import { formatCount, formatMinute, formatTimestamp, plural } from '@/lib/format';
import {
  WAF_EVIDENCE_COUNTERS,
  wafActionText,
  wafEvidenceNoteText,
  wafManagedRuleText,
  wafRouteKindText,
  wafRuleText,
} from './waf-evidence-labels';
import { useFindingEvidence } from './findings-api';

/**
 * A evidência de um ataque web visto nos logs do balanceador: contagens, caminhos mascarados, endereços, amostras e onde está a
 * linha original, no S3 do próprio cliente. Tudo o que veio da internet (caminhos, User-Agent, chaves) é mostrado como texto, por
 * um schema estrito, e nunca como HTML nem como link.
 */

function Block({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-1.5">
      <h4 id={id} className="text-sm font-medium">
        {title}
      </h4>
      {children}
    </section>
  );
}

function Facts({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  return (
    <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-4 gap-y-1 text-sm">
      {rows.map(([label, value]) => (
        <Fragment key={label}>
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="min-w-0 font-medium wrap-anywhere">{value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

/** Barras horizontais com o rótulo e o número de cada uma: a barra só reforça, o número está escrito. */
function Bars({
  label,
  items,
}: {
  label: string;
  items: readonly { key: string; name: ReactNode; count: number; note?: string }[];
}) {
  const largest = Math.max(1, ...items.map((item) => item.count));
  return (
    <ul aria-label={label} className="space-y-1.5 text-xs">
      {items.map((item) => (
        <li key={item.key} className="space-y-0.5">
          <div className="flex items-baseline justify-between gap-3">
            <span className="min-w-0 wrap-anywhere">{item.name}</span>
            <span className="shrink-0 tabular-nums">
              {formatCount(item.count)}
              {item.note !== undefined && <span className="text-muted-foreground"> {item.note}</span>}
            </span>
          </div>
          <div aria-hidden className="h-1.5 overflow-hidden rounded-full bg-foreground/10">
            <div
              className="h-full rounded-full bg-foreground/60"
              style={{ width: `${Math.max(1, (item.count / largest) * 100)}%` }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

function Chips({ label, items }: { label: string; items: readonly string[] }) {
  return (
    <ul aria-label={label} className="flex flex-wrap gap-1.5">
      {items.map((item) => (
        <li key={item} className="rounded border px-2 py-0.5 text-xs wrap-anywhere">
          {item}
        </li>
      ))}
    </ul>
  );
}

/** A chave do arquivo no bucket do cliente, com o botão de copiar: texto, nunca um link. */
function Pointer({ objectKey, minute }: { objectKey: string; minute: string }) {
  const [copied, setCopied] = useState(false);
  const at = formatMinute(minute);
  return (
    <li className="space-y-1 px-3 py-2">
      <p className="text-xs text-muted-foreground">Minuto de {at}</p>
      <p className="font-mono text-xs break-all">{objectKey}</p>
      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={() => void navigator.clipboard?.writeText(objectKey).then(() => setCopied(true))}
        aria-label={`Copiar a chave do arquivo do minuto de ${at}`}
      >
        <Copy aria-hidden />
        {copied ? 'Copiada' : 'Copiar a chave'}
      </Button>
    </li>
  );
}

function Counters({ evidence }: { evidence: FindingWebEvidence }) {
  const { counters, blockedPercent, truncated } = evidence;
  const rows = EVIDENCE_COUNTERS.filter(({ key }) => key === 'requests' || counters[key] > 0).map(
    ({ key, label }) =>
      [
        label,
        key === 'blocked' && blockedPercent > 0
          ? `${formatCount(counters[key])} (${blockedPercent}%)`
          : `${truncated ? 'pelo menos ' : ''}${formatCount(counters[key])}`,
      ] as const,
  );
  return <Facts rows={rows} />;
}

/** Uma amostra por linha, sem tabela: no painel estreito, a resposta e os bytes ficariam escondidos. */
function Samples({ samples }: { samples: FindingWebEvidence['samples'] }) {
  return (
    <ul aria-label="Amostras das requisições" className="divide-y rounded-md border text-xs">
      {samples.map((sample, index) => (
        <li key={`${sample.at}|${index}`} className="space-y-0.5 px-3 py-1.5">
          <p className="font-mono break-all">
            {sample.method} {sample.path}
          </p>
          <p className="text-muted-foreground tabular-nums">
            {formatTimestamp(sample.at)} ·{' '}
            {sample.status === 0 ? 'sem resposta' : `resposta ${sample.status}`} ·{' '}
            {plural(sample.bytes, 'byte', 'bytes')}
          </p>
        </li>
      ))}
    </ul>
  );
}

/** A evidência inteira, já validada. */
export function EvidenceView({
  evidence,
  samplesPurgedAt,
}: {
  evidence: FindingWebEvidence;
  samplesPurgedAt: string | null;
}) {
  const what = webRuleText(evidence.ruleId);
  const route = routeText(evidence.routeKind, evidence.routeSemantics);
  const facts: [string, ReactNode][] = [];
  if (evidence.client !== null) facts.push(['Endereço', <code key="c">{evidence.client}</code>]);
  if (evidence.clientClass !== null && evidence.clientClass !== 'direct') {
    facts.push(['Origem', clientClassText(evidence.clientClass)]);
  }
  if (evidence.host !== null) facts.push(['Host', <code key="h">{evidence.host}</code>]);
  if (evidence.route !== null) {
    facts.push([
      'Rota',
      <Fragment key="r">
        <code>{evidence.route}</code>
        {route !== null && <span className="block text-xs font-normal text-muted-foreground">{route}</span>}
      </Fragment>,
    ]);
  }
  facts.push(['Atividade', `${formatMinute(evidence.firstSeenAt)} a ${formatMinute(evidence.lastSeenAt)}`]);
  facts.push(['Janela contada', `${formatMinute(evidence.windowFrom)} a ${formatMinute(evidence.windowTo)}`]);
  const clients = evidence.counters.clients;
  const expired = samplesPurgedAt !== null;

  return (
    <div className="space-y-4">
      {what !== null && <p className="text-sm">{what}</p>}
      <Facts rows={facts} />
      <Block title="Contagens da janela">
        <Counters evidence={evidence} />
      </Block>

      {evidence.notes.length > 0 && (
        <Block title="O que saber antes de concluir">
          <ul className="list-disc space-y-1 pl-5 text-sm">
            {evidence.notes.map((note) => (
              <li key={note}>{evidenceNoteText(note)}</li>
            ))}
          </ul>
        </Block>
      )}

      {evidence.statuses.length > 0 && (
        <Block title="Respostas da aplicação">
          <Bars
            label="Requisições por código de resposta"
            items={evidence.statuses.map(({ status, count }) => ({
              key: status,
              name: statusText(status),
              count,
            }))}
          />
        </Block>
      )}

      {evidence.clients.length > 0 && (
        <Block
          title={`Endereços (${formatCount(evidence.clients.length)} de ${formatCount(Math.max(clients, evidence.clients.length))})`}
        >
          <Bars
            label="Endereços, do mais ativo ao menos ativo"
            items={evidence.clients.map((item) => ({
              key: item.client,
              name: <code>{item.client}</code>,
              count: item.count,
              note: `de ${plural(item.requests, 'requisição', 'requisições')}`,
            }))}
          />
        </Block>
      )}

      {evidence.probeFamilies.length > 0 && (
        <Block title="O que foi procurado">
          <Chips label="Famílias de caminhos sensíveis" items={evidence.probeFamilies.map(probeFamilyText)} />
        </Block>
      )}

      {evidence.routes.length > 0 && (
        <Block title="Caminhos mais pedidos">
          <Bars
            label="Caminhos mais pedidos, mascarados"
            items={evidence.routes.map(({ path, count }) => ({
              key: path,
              name: <code>{path}</code>,
              count,
            }))}
          />
          <p className="text-xs text-muted-foreground">
            Os caminhos são mascarados antes de ser guardados: números, identificadores, e-mails e códigos
            viram marcadores como {'{num}'} e {'{token}'}. A parte depois de ? nunca é guardada.
          </p>
        </Block>
      )}

      {(evidence.userAgents.families.length > 0 || evidence.userAgents.sample !== null) && (
        <Block title="Como se identificou (User-Agent)">
          {evidence.userAgents.families.length > 0 && (
            <Chips label="Famílias de User-Agent" items={evidence.userAgents.families.map(uaFamilyText)} />
          )}
          {evidence.userAgents.sample !== null && (
            <p className="font-mono text-xs break-all">{evidence.userAgents.sample}</p>
          )}
          <p className="text-xs text-muted-foreground">
            Quem ataca escolhe este texto: ele acusa ou descreve, e nunca inocenta.
          </p>
        </Block>
      )}

      {expired ? (
        <p role="note" className="rounded-md border bg-foreground/[0.03] p-3 text-sm">
          As amostras e as indicações dos arquivos expiraram em {formatMinute(samplesPurgedAt)}: elas ficam{' '}
          {RAW_EVENT_RETENTION_DAYS} dias. As contagens acima continuam, pelo histórico do plano. As linhas
          originais seguem no seu S3, pela sua retenção.
        </p>
      ) : (
        <>
          {evidence.samples.length > 0 && (
            <Block title="Amostras, mascaradas">
              <Samples samples={evidence.samples} />
            </Block>
          )}
          {evidence.pointers.length > 0 && (
            <Block title="Onde estão as linhas originais">
              <p className="text-xs text-muted-foreground">
                O Verax não guarda a linha do log. Abra no seu S3 o arquivo abaixo, no bucket do log deste
                balanceador (o nome do bucket está em Contas cloud), e procure pelo minuto.
              </p>
              <ul className="divide-y rounded-md border">
                {evidence.pointers.map((pointer) => (
                  <Pointer key={`${pointer.objectKey}|${pointer.minute}`} {...pointer} />
                ))}
              </ul>
            </Block>
          )}
          {(evidence.samples.length > 0 || evidence.pointers.length > 0) && (
            <p className="text-xs text-muted-foreground">
              As amostras e as indicações dos arquivos ficam {RAW_EVENT_RETENTION_DAYS} dias.
            </p>
          )}
        </>
      )}
    </div>
  );
}

/** O volume em GB, com uma casa (o que a AWS cobra por GB varrido). */
function gigabytes(bytes: number): string {
  return `${(bytes / 1000 ** 3).toLocaleString('pt-BR', { maximumFractionDigits: 2 })} GB`;
}

/**
 * A evidência de um alerta do log do WAF lido de passagem (versão 2): as contagens que a consulta agregada trouxe da conta do
 * cliente, a impressão JA4, a rota mascarada, a regra gerenciada e poucas amostras. Nenhuma linha do log saiu da AWS do
 * cliente: as originais estão no grupo do CloudWatch Logs dele.
 */
export function WafEvidenceView({
  evidence,
  samplesPurgedAt,
}: {
  evidence: FindingWafEvidence;
  samplesPurgedAt: string | null;
}) {
  const what = wafRuleText(evidence.ruleId);
  const facts: [string, ReactNode][] = [];
  if (evidence.ja4 !== null) facts.push(['Impressão TLS (JA4)', <code key="j">{evidence.ja4}</code>]);
  if (evidence.client !== null) facts.push(['Endereço', <code key="c">{evidence.client}</code>]);
  if (evidence.route !== null) {
    const kind = wafRouteKindText(evidence.routeKind);
    facts.push([
      'Rota',
      <Fragment key="r">
        <code>{evidence.route}</code>
        {kind !== null && <span className="block text-xs font-normal text-muted-foreground">{kind}</span>}
      </Fragment>,
    ]);
  }
  if (evidence.managedRule !== null)
    facts.push(['Regra gerenciada', wafManagedRuleText(evidence.managedRule)]);
  if (evidence.baseline.ja4SeenHours !== null) {
    facts.push([
      'Histórico da impressão',
      `vista em ${plural(evidence.baseline.ja4SeenHours, 'hora', 'horas')}`,
    ]);
  } else if (evidence.ja4 !== null) {
    facts.push([
      'Histórico da impressão',
      evidence.baseline.learning ? 'ainda aprendendo (menos de 7 dias)' : 'nunca vista neste ambiente',
    ]);
  }
  facts.push(['Atividade', `${formatMinute(evidence.firstSeenAt)} a ${formatMinute(evidence.lastSeenAt)}`]);
  facts.push([
    'Janela analisada',
    `${formatMinute(evidence.windowFrom)} a ${formatMinute(evidence.windowTo)}`,
  ]);
  facts.push(['Grupo do log', <code key="g">{evidence.logGroup}</code>]);
  const counters = WAF_EVIDENCE_COUNTERS.filter(
    ({ key }) => key === 'requests' || evidence.counters[key] > 0,
  ).map(
    ({ key, label }) =>
      [label, `${evidence.truncated ? 'pelo menos ' : ''}${formatCount(evidence.counters[key])}`] as const,
  );
  const expired = samplesPurgedAt !== null;
  const cost = (evidence.scannedBytes / 1000 ** 3) * WAF_INSIGHTS_USD_PER_GB_SCANNED;

  return (
    <div className="space-y-4">
      {what !== null && <p className="text-sm">{what}</p>}
      <Facts rows={facts} />
      <Block title="Contagens da janela">
        <Facts rows={counters} />
      </Block>

      {evidence.notes.length > 0 && (
        <Block title="O que saber antes de concluir">
          <ul className="list-disc space-y-1 pl-5 text-sm">
            {evidence.notes.map((note) => (
              <li key={note}>{wafEvidenceNoteText(note)}</li>
            ))}
          </ul>
        </Block>
      )}

      {evidence.probeFamilies.length > 0 && (
        <Block title="O que foi procurado">
          <Chips label="Famílias de caminhos sensíveis" items={evidence.probeFamilies.map(probeFamilyText)} />
        </Block>
      )}

      {evidence.routes.length > 0 && (
        <Block title="Rotas e o que o WAF fez">
          <Bars
            label="Rotas, mascaradas, com a ação do WAF"
            items={evidence.routes.map(({ path, action, requests, clients }) => ({
              key: `${path}|${action}`,
              name: (
                <>
                  <code>{path}</code> <span className="text-muted-foreground">({wafActionText(action)})</span>
                </>
              ),
              count: requests,
              note: `de ${plural(clients, 'endereço', 'endereços')}`,
            }))}
          />
          <p className="text-xs text-muted-foreground">
            As rotas são mascaradas antes de sair da sua conta: números e identificadores viram {'{num}'}. A
            query string e os cabeçalhos, fora o User-Agent, não saem da sua conta.
          </p>
        </Block>
      )}

      {(evidence.userAgents.families.length > 0 || evidence.userAgents.sample !== null) && (
        <Block title="Como se identificou (User-Agent)">
          {evidence.userAgents.families.length > 0 && (
            <Chips label="Famílias de User-Agent" items={evidence.userAgents.families.map(uaFamilyText)} />
          )}
          {evidence.userAgents.sample !== null && (
            <p className="font-mono text-xs break-all">{evidence.userAgents.sample}</p>
          )}
          <p className="text-xs text-muted-foreground">
            Quem ataca escolhe este texto: ele acusa ou descreve, e nunca inocenta.
          </p>
        </Block>
      )}

      {expired ? (
        <p role="note" className="rounded-md border bg-foreground/[0.03] p-3 text-sm">
          As amostras expiraram em {formatMinute(samplesPurgedAt)}: elas ficam {RAW_EVENT_RETENTION_DAYS}{' '}
          dias. As contagens acima continuam. As linhas originais seguem no grupo {evidence.logGroup} do seu
          CloudWatch Logs, pela sua retenção.
        </p>
      ) : (
        evidence.samples.length > 0 && (
          <Block title="Amostras, mascaradas">
            <ul aria-label="Amostras das requisições" className="divide-y rounded-md border text-xs">
              {evidence.samples.map((sample, index) => (
                <li key={`${sample.at}|${index}`} className="space-y-0.5 px-3 py-1.5">
                  <p className="font-mono break-all">{sample.path}</p>
                  <p className="text-muted-foreground tabular-nums">
                    {formatTimestamp(sample.at)} · {wafActionText(sample.action)}
                    {sample.client !== null && <> · {sample.client}</>}
                  </p>
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">
              Para ver as linhas, abra o CloudWatch Logs Insights na sua conta, no grupo {evidence.logGroup},
              no minuto de cada amostra. As amostras ficam {RAW_EVENT_RETENTION_DAYS} dias.
            </p>
          </Block>
        )
      )}

      <p className="text-xs text-muted-foreground">
        A consulta desta janela varreu {gigabytes(evidence.scannedBytes)} na sua conta da AWS (cerca de US${' '}
        {cost.toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 4 })}, cobrados pela
        AWS). Nenhuma linha do log saiu da sua conta.
      </p>
    </div>
  );
}

/**
 * A seção da evidência no detalhe de um alerta do ALB ou do log do WAF lido de passagem. O nó de antes, que não tem a rota,
 * fica sem ela.
 */
export function FindingEvidenceSection({ finding }: { finding: Pick<FindingDetail, 'id' | 'source'> }) {
  const id = useId();
  const query = useFindingEvidence(finding.id);
  if (query.data === null) return null;
  return (
    <section aria-labelledby={id} className="space-y-3 rounded-md border p-3">
      <h3 id={id} className="text-sm font-semibold">
        Evidência
      </h3>
      {query.data === undefined ? (
        query.error ? (
          <ErrorState error={query.error} onRetry={() => void query.refetch()} />
        ) : (
          <LoadingState rows={3} label="Carregando a evidência" />
        )
      ) : query.data.evidence === null ? (
        <p className="text-sm text-muted-foreground">
          {finding.source === 'waf'
            ? 'Este alerta não tem evidência guardada. As linhas originais estão no seu CloudWatch Logs, no grupo do log do WAF, no horário do alerta.'
            : 'Este alerta não tem evidência guardada. As linhas originais estão no seu S3, no bucket do log do balanceador, no horário do alerta.'}
        </p>
      ) : query.data.evidence.version === 2 ? (
        <WafEvidenceView evidence={query.data.evidence} samplesPurgedAt={query.data.samplesPurgedAt} />
      ) : (
        <EvidenceView evidence={query.data.evidence} samplesPurgedAt={query.data.samplesPurgedAt} />
      )}
    </section>
  );
}
