import {
  agentIdOfRef,
  type ExplanationChange,
  type FindingEvidence,
  findingHasOwnEvidence,
  type FindingWafEvidence,
  type FindingWebEvidence,
  type IncidentExport,
  type IncidentExportFinding,
} from '@verax/shared';
import { Fragment, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { VeraxWordmark } from '@/components/brand/logo';
import { SEVERITY_STYLES } from '@/design/severity';
import { findingExplanationOf } from '@/features/findings/explanation';
import { IP_LIST_LABELS, IP_NETWORK_LABELS } from '@/features/findings/ip-network-labels';
import {
  CLOSE_REASON_LABELS,
  FINDING_SOURCE_LABELS,
  FINDING_STATUS_LABELS,
  findingOriginId,
} from '@/features/findings/labels';
import {
  WAF_EVIDENCE_COUNTERS,
  wafActionText,
  wafEvidenceNoteText,
  wafManagedRuleText,
  wafRouteKindText,
  wafRuleText,
} from '@/features/findings/waf-evidence-labels';
import { guidanceLabel } from '@/features/incidents/guidance-format';
import { actorText, eventChanges, eventTitle } from '@/features/incidents/history-text';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import {
  incidentRecommendation,
  incidentSummary,
  incidentTitle,
  parseKeys,
} from '@/features/incidents/narrative';
import {
  formatDueDate,
  PRIORITY_LABELS,
  STATUS_LABELS as REMEDIATION_STATUS_LABELS,
} from '@/features/remediation/labels';
import { TACTIC_LABELS } from '@/features/reports/labels';
import {
  EVIDENCE_COUNTERS,
  evidenceNoteText,
  probeFamilyText,
  routeText,
} from '@/features/web-attacks/evidence-labels';
import { webRuleText } from '@/features/web-attacks/web-logs-labels';
import { formatCount, formatMinute, formatTimestamp, plural } from '@/lib/format';
import './incident-export.css';

/** Quantos itens de cada lista da explicação e da evidência entram no PDF; o resto fica contado (e está no JSON). */
const LIST_LIMIT = 20;
const ROUTE_LIMIT = 5;

type Row = readonly [label: string, value: ReactNode];

function Severity({ severity }: { severity: keyof typeof SEVERITY_STYLES }) {
  const { icon: Icon, label } = SEVERITY_STYLES[severity];
  return (
    <span className="inc-sev">
      <Icon aria-hidden className={`inc-icon inc-sev--${severity}`} />
      {label}
    </span>
  );
}

/** Rótulo e valor; o valor vazio não entra. */
function Facts({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  const shown = rows.filter(([, value]) => value !== null && value !== undefined && value !== '');
  if (shown.length === 0) return null;
  return (
    <dl className="inc-facts">
      {shown.map(([label, value]) => (
        <Fragment key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

function Chips({ items }: { items: readonly string[] }) {
  const shown = items.slice(0, LIST_LIMIT);
  return (
    <ul className="inc-chips">
      {shown.map((item) => (
        <li key={item}>{item}</li>
      ))}
      {items.length > shown.length && <li>e mais {formatCount(items.length - shown.length)}</li>}
    </ul>
  );
}

const CHANGE_TITLES: Readonly<Record<ExplanationChange['kind'], string>> = {
  diff: 'Antes e depois',
  delta: 'O que mudou',
  snapshot: 'Como ficou',
  unchanged: 'Antes e depois',
};

function ChangeBox({ change }: { change: ExplanationChange }) {
  const lists: [string, string[]][] = [
    [`Incluídos (${change.added.length})`, change.added],
    [`Retirados (${change.removed.length})`, change.removed],
    [`Com a ação trocada (${change.changed.length})`, change.changed],
    ...(change.kind === 'snapshot' || change.kind === 'unchanged'
      ? [
          [
            `${change.noun.charAt(0).toUpperCase()}${change.noun.slice(1)} agora (${change.currentTotal ?? change.current.length})`,
            change.current,
          ] as [string, string[]],
        ]
      : []),
  ];
  return (
    <div className="inc-box">
      <p>
        <strong>{CHANGE_TITLES[change.kind]}.</strong> {change.note}
        {change.previousAt !== null && ` Estado anterior registrado em ${formatMinute(change.previousAt)}.`}
      </p>
      <Facts
        rows={lists
          .filter(([, items]) => items.length > 0)
          .map(([label, items]) => [label, <Chips key={label} items={items} />] as const)}
      />
    </div>
  );
}

/** Uma contagem que é um piso (o teto de memória ou de linhas) diz "pelo menos". */
const counted = (value: number, floor: boolean) => `${floor ? 'pelo menos ' : ''}${formatCount(value)}`;

function WebEvidenceSummary({ evidence }: { evidence: FindingWebEvidence }) {
  const route = routeText(evidence.routeKind, evidence.routeSemantics);
  const counters = EVIDENCE_COUNTERS.filter(
    ({ key }) => key === 'requests' || evidence.counters[key] > 0,
  ).map(({ key, label }): Row => {
    const value = counted(evidence.counters[key], evidence.truncated);
    return [
      label,
      key === 'blocked' && evidence.blockedPercent > 0 ? `${value} (${evidence.blockedPercent}%)` : value,
    ];
  });
  return (
    <>
      {webRuleText(evidence.ruleId) !== null && <p>{webRuleText(evidence.ruleId)}</p>}
      <Facts
        rows={[
          ['Endereço', evidence.client && <span className="inc-mono">{evidence.client}</span>],
          ['Host', evidence.host && <span className="inc-mono">{evidence.host}</span>],
          [
            'Rota',
            evidence.route && (
              <>
                <span className="inc-mono">{evidence.route}</span>
                {route !== null && ` (${route})`}
              </>
            ),
          ],
          ['Atividade', `${formatMinute(evidence.firstSeenAt)} a ${formatMinute(evidence.lastSeenAt)}`],
          ['Janela contada', `${formatMinute(evidence.windowFrom)} a ${formatMinute(evidence.windowTo)}`],
          ...counters,
          [
            'Caminhos mais pedidos',
            evidence.routes.length > 0 && (
              <Chips
                items={evidence.routes
                  .slice(0, ROUTE_LIMIT)
                  .map(({ path, count }) => `${path} (${formatCount(count)})`)}
              />
            ),
          ],
          [
            'O que foi procurado',
            evidence.probeFamilies.length > 0 && (
              <Chips items={evidence.probeFamilies.map(probeFamilyText)} />
            ),
          ],
        ]}
      />
      {evidence.notes.length > 0 && (
        <ul className="inc-list">
          {evidence.notes.map((note) => (
            <li key={note}>{evidenceNoteText(note)}</li>
          ))}
        </ul>
      )}
    </>
  );
}

function WafEvidenceSummary({ evidence }: { evidence: FindingWafEvidence }) {
  const kind = wafRouteKindText(evidence.routeKind);
  return (
    <>
      {wafRuleText(evidence.ruleId) !== null && <p>{wafRuleText(evidence.ruleId)}</p>}
      <Facts
        rows={[
          ['Impressão TLS (JA4)', evidence.ja4 && <span className="inc-mono">{evidence.ja4}</span>],
          ['Endereço', evidence.client && <span className="inc-mono">{evidence.client}</span>],
          [
            'Rota',
            evidence.route && (
              <>
                <span className="inc-mono">{evidence.route}</span>
                {kind !== null && ` (${kind})`}
              </>
            ),
          ],
          ['Regra gerenciada', evidence.managedRule && wafManagedRuleText(evidence.managedRule)],
          ['Atividade', `${formatMinute(evidence.firstSeenAt)} a ${formatMinute(evidence.lastSeenAt)}`],
          ['Janela analisada', `${formatMinute(evidence.windowFrom)} a ${formatMinute(evidence.windowTo)}`],
          ['Grupo do log', <span className="inc-mono">{evidence.logGroup}</span>],
          ...WAF_EVIDENCE_COUNTERS.filter(({ key }) => key === 'requests' || evidence.counters[key] > 0).map(
            ({ key, label }): Row => [label, counted(evidence.counters[key], evidence.truncated)],
          ),
          [
            'Rotas e o que o WAF fez',
            evidence.routes.length > 0 && (
              <Chips
                items={evidence.routes
                  .slice(0, ROUTE_LIMIT)
                  .map(
                    ({ path, action, requests }) =>
                      `${path} (${wafActionText(action)}, ${plural(requests, 'requisição', 'requisições')})`,
                  )}
              />
            ),
          ],
          [
            'O que foi procurado',
            evidence.probeFamilies.length > 0 && (
              <Chips items={evidence.probeFamilies.map(probeFamilyText)} />
            ),
          ],
        ]}
      />
      {evidence.notes.length > 0 && (
        <ul className="inc-list">
          {evidence.notes.map((note) => (
            <li key={note}>{wafEvidenceNoteText(note)}</li>
          ))}
        </ul>
      )}
    </>
  );
}

/** A evidência resumida: o que ela diz e as contagens. As amostras e os ponteiros ficam no JSON. */
function EvidenceSummary({ evidence }: { evidence: FindingEvidence }) {
  if (evidence.evidence === null) return null;
  return (
    <>
      <h4>Evidência (resumo)</h4>
      <div className="inc-box">
        {evidence.evidence.version === 2 ? (
          <WafEvidenceSummary evidence={evidence.evidence} />
        ) : (
          <WebEvidenceSummary evidence={evidence.evidence} />
        )}
        <p className="inc-note">
          {evidence.samplesPurgedAt !== null
            ? `As amostras expiraram em ${formatMinute(evidence.samplesPurgedAt)}; as contagens continuam.`
            : 'As amostras mascaradas e onde estão as linhas originais estão no JSON da exportação.'}
        </p>
      </div>
    </>
  );
}

function FindingBlock({ item, index, total }: { item: IncidentExportFinding; index: number; total: number }) {
  const { detail, evidence, change, assessment } = item;
  const explanation = findingExplanationOf(detail, change);
  const agentId = agentIdOfRef(detail.accountId);
  const closeReason = assessment.closeReason;
  const reputation = assessment.reputation;
  const rows: Row[] = [
    ['Quando', formatTimestamp(detail.occurredAt)],
    [
      'Severidade',
      <>
        <Severity severity={detail.severity} />
        {assessment.baseSeverity !== assessment.severity &&
          ` (pela regra: ${SEVERITY_STYLES[assessment.baseSeverity].label})`}
      </>,
    ],
    [
      'Status',
      `${FINDING_STATUS_LABELS[detail.status].label}${closeReason ? ` · ${CLOSE_REASON_LABELS[closeReason].label}` : ''}`,
    ],
    ['Fonte', FINDING_SOURCE_LABELS[detail.source]],
    ['Regra', `${detail.ruleId} (nível ${detail.ruleLevel})`],
    [agentId === null ? 'Conta' : 'Agente', <span className="inc-mono">{agentId ?? detail.accountId}</span>],
    ['Região', detail.region],
    ['Recurso', detail.resource && <span className="inc-mono">{detail.resource}</span>],
    [
      'Usuário',
      detail.actor.user && `${detail.actor.user}${detail.actor.type ? ` (${detail.actor.type})` : ''}`,
    ],
    [
      // No Cloudflare, o campo guarda o ID do token de API usado na ação (não é segredo).
      detail.source === 'cloudflare_audit' ? 'ID do token de API' : 'Chave de acesso',
      detail.actor.accessKeyId && <span className="inc-mono">{detail.actor.accessKeyId}</span>,
    ],
    ['IP de origem', detail.actor.ip && <span className="inc-mono">{detail.actor.ip}</span>],
    ['Evento', detail.eventName],
    ['Táticas', detail.mitreTactics.map((tactic) => TACTIC_LABELS[tactic] ?? tactic).join(', ')],
    ['Técnicas', detail.mitreTechniques.join(', ')],
  ];
  return (
    <article className="inc-alert" data-alert={detail.id}>
      <header>
        <p className="inc-label">
          Alerta {index + 1} de {total}
        </p>
        <h3>{detail.title}</h3>
      </header>
      <Facts rows={rows} />

      {assessment.reasons.length > 0 && (
        <>
          <h4>Por que esta severidade</h4>
          <ul className="inc-list">
            {assessment.reasons.map((reason, index) => (
              <li key={`${reason.code}-${index}`}>{reason.text}</li>
            ))}
          </ul>
        </>
      )}

      {reputation && (
        <>
          <h4>Reputação do IP de origem</h4>
          <Facts
            rows={[
              [
                'Rede',
                reputation.asn !== null &&
                  `AS${reputation.asn}${reputation.org !== null ? ` · ${reputation.org}` : ''}`,
              ],
              ['Tipo de rede', IP_NETWORK_LABELS[reputation.network]],
              [
                'Listas',
                reputation.lists.length === 0
                  ? 'Em nenhuma lista pública'
                  : reputation.lists.map((list) => IP_LIST_LABELS[list].label).join(', '),
              ],
              [
                'IP compartilhado',
                reputation.sharedIpPossible && 'Possível (CGNAT): bloquear pode atingir outras pessoas',
              ],
            ]}
          />
        </>
      )}

      {explanation && (
        <>
          <h4>O que aconteceu</h4>
          <p className="inc-text">{explanation.summary}</p>
          {explanation.failed && (
            <p>A AWS recusou esta chamada: nada mudou de fato, mas houve a tentativa.</p>
          )}
          <Facts rows={explanation.facts.map((fact) => [fact.label, fact.value] as const)} />
          {explanation.change && <ChangeBox change={explanation.change} />}
          <p>
            <strong>Por que importa:</strong> {explanation.why}
          </p>
          <p>
            <strong>O que conferir:</strong> {explanation.check}
          </p>
          {explanation.suggestion && <p className="inc-box">{explanation.suggestion}</p>}
          {explanation.basis === 'fields' && (
            <p className="inc-note">
              Os detalhes da alteração não estão disponíveis para este alerta; a explicação usa só os campos
              acima.
            </p>
          )}
        </>
      )}

      <EvidenceSummary evidence={evidence} />

      <h4>Comentários ({formatCount(detail.commentCount)})</h4>
      {detail.comments.length === 0 ? (
        <p className="inc-note">Sem comentários.</p>
      ) : (
        <ol className="inc-events">
          {detail.comments.map((comment) => (
            <li key={comment.id}>
              <p className="inc-note">
                {formatTimestamp(comment.createdAt)} · {comment.author.name}
              </p>
              <p className="inc-text">{comment.body}</p>
            </li>
          ))}
        </ol>
      )}
      {detail.commentCount > detail.comments.length && (
        <p className="inc-note">Os {formatCount(detail.comments.length)} mais recentes.</p>
      )}

      {detail.rawEvent !== null ? (
        <p className="inc-note">Evento do alerta: no arquivo JSON da exportação.</p>
      ) : (
        !findingHasOwnEvidence(detail) && <p className="inc-note">Evento do alerta: não disponível.</p>
      )}
    </article>
  );
}

interface DocumentSection {
  key: string;
  title: string;
  className?: string;
  body: ReactNode;
}

function sectionsOf(exported: IncidentExport): DocumentSection[] {
  const { incident, history, guidance, remediations, findings, omittedFindings } = exported;
  const keys = parseKeys(incident.keys);
  const resolution = history.resolution;
  const sections: DocumentSection[] = [];

  sections.push({
    key: 'resumo',
    title: 'Resumo',
    body: (
      <>
        <p>{incidentSummary(incident)}</p>
        <p className="inc-box">
          <strong>Primeiro passo:</strong> {incidentRecommendation(incident)}
        </p>
        <Facts
          rows={[
            ['Primeiro alerta', formatTimestamp(incident.firstSeenAt)],
            ['Último alerta', formatTimestamp(incident.lastSeenAt)],
            ['Confirmado por', incident.createdBy?.name],
          ]}
        />
      </>
    ),
  });

  if (guidance) {
    sections.push({
      key: 'orientacao',
      title: 'Orientação da Verax',
      body: (
        <>
          <Facts
            rows={[
              ['Situação', guidanceLabel(guidance, new Date(exported.generatedAt))],
              ['Prazo começou', formatMinute(guidance.startedAt)],
              ['Orientar até', formatMinute(guidance.dueAt)],
              [
                'Registrada',
                guidance.doneAt !== null &&
                  `${formatMinute(guidance.doneAt)}${guidance.by ? ` por ${guidance.by.name}` : ''}`,
              ],
            ]}
          />
          {guidance.note && <p className="inc-box inc-text">{guidance.note}</p>}
        </>
      ),
    });
  }

  sections.push({
    key: 'tratamento',
    title: 'Tratamento',
    body: (
      <>
        <Facts
          rows={[
            ['Status', INCIDENT_STATUS_LABELS[incident.status].label],
            ['Responsável', incident.assignee?.name ?? 'Ninguém'],
            [
              'Concluído',
              resolution &&
                `${formatTimestamp(resolution.at)}${resolution.by ? ` por ${resolution.by.name}` : ''}`,
            ],
          ]}
        />
        {resolution && (
          <p className="inc-box inc-text">
            {resolution.note ? (
              <>
                <strong>Observação:</strong> {resolution.note}
              </>
            ) : resolution.bulk ? (
              'Concluído ao desfazer a triagem em massa, sem observação.'
            ) : (
              'Concluído antes do histórico, sem observação.'
            )}
          </p>
        )}
      </>
    ),
  });

  sections.push({
    key: 'historico',
    title: 'Histórico',
    body:
      history.items.length === 0 ? (
        <p className="inc-note">Nenhum evento registrado.</p>
      ) : (
        <>
          {history.truncated && <p className="inc-note">Os eventos mais recentes.</p>}
          <ol className="inc-events">
            {history.items.map((event) => (
              <li key={event.id}>
                <p className="inc-note">
                  {formatTimestamp(event.at)} · {actorText(event)}
                </p>
                <p>
                  <strong>{eventTitle(event)}</strong>
                </p>
                {eventChanges(event).map((text) => (
                  <p key={text}>{text}</p>
                ))}
                {/* O texto da orientação já está na seção dela. */}
                {event.note && event.kind !== 'guidance' && <p className="inc-text">{event.note}</p>}
              </li>
            ))}
          </ol>
        </>
      ),
  });

  sections.push({
    key: 'correcoes',
    title: 'Correções',
    body:
      remediations.items.length === 0 ? (
        <p className="inc-note">Nenhuma correção ligada a este incidente.</p>
      ) : (
        <>
          <table className="inc-table">
            <thead>
              <tr>
                <th scope="col">Correção</th>
                <th scope="col">Prioridade</th>
                <th scope="col">Status</th>
                <th scope="col">Responsável</th>
                <th scope="col">Prazo</th>
              </tr>
            </thead>
            <tbody>
              {remediations.items.map((action) => (
                <tr key={action.id}>
                  <td>
                    <strong>{action.title}</strong>
                    {action.description && <p className="inc-note inc-text">{action.description}</p>}
                  </td>
                  <td>{PRIORITY_LABELS[action.priority]}</td>
                  <td>
                    {REMEDIATION_STATUS_LABELS[action.status]}
                    {action.overdue && ' (atrasada)'}
                  </td>
                  <td>{action.assignee?.name ?? 'Ninguém'}</td>
                  <td>{formatDueDate(action.dueDate)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {remediations.total > remediations.items.length && (
            <p className="inc-note">
              {formatCount(remediations.items.length)} de {formatCount(remediations.total)}: as outras estão
              em Correções.
            </p>
          )}
        </>
      ),
  });

  sections.push({
    key: 'linha-do-tempo',
    title: `Linha do tempo (${plural(incident.findingCount, 'alerta', 'alertas')})`,
    body: (
      <>
        <table className="inc-table">
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">Quando</th>
              <th scope="col">Severidade</th>
              <th scope="col">Alerta</th>
              <th scope="col">Status</th>
              <th scope="col">Fonte</th>
            </tr>
          </thead>
          <tbody>
            {incident.findings.map((finding, index) => (
              <tr key={finding.id}>
                <td>{index + 1}</td>
                <td>{formatTimestamp(finding.occurredAt)}</td>
                <td>
                  <Severity severity={finding.severity} />
                </td>
                <td>{finding.title}</td>
                <td>{FINDING_STATUS_LABELS[finding.status].label}</td>
                <td>
                  {[finding.actor.user ?? finding.actor.ip, FINDING_SOURCE_LABELS[finding.source]]
                    .filter(Boolean)
                    .join(' · ')}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {incident.findingCount > incident.findings.length && (
          <p className="inc-note">
            Os {formatCount(incident.findings.length)} alertas mais recentes de{' '}
            {formatCount(incident.findingCount)}.
          </p>
        )}
      </>
    ),
  });

  const agents = incident.accounts.some((origin) => agentIdOfRef(origin) !== null);
  sections.push({
    key: 'ativos',
    title: 'Ativos envolvidos',
    body: (
      <Facts
        rows={(
          [
            [agents ? 'Contas e agentes' : 'Contas', incident.accounts.map(findingOriginId)],
            ['Recursos', incident.resources],
            ['Usuários', keys.user ?? []],
            ['Chaves de acesso', keys.key ?? []],
            ['IPs de origem', keys.ip ?? []],
          ] as const
        ).map(([label, values]): Row => [
          label,
          values.length > 0 && (
            <ul className="inc-chips inc-mono">
              {values.map((value) => (
                <li key={value}>{value}</li>
              ))}
            </ul>
          ),
        ])}
      />
    ),
  });

  if (incident.mitreTactics.length + incident.mitreTechniques.length > 0) {
    sections.push({
      key: 'mitre',
      title: 'MITRE ATT&CK',
      body: (
        <Facts
          rows={[
            [
              'Táticas',
              incident.mitreTactics.length > 0 && (
                <Chips items={incident.mitreTactics.map((tactic) => TACTIC_LABELS[tactic] ?? tactic)} />
              ),
            ],
            ['Técnicas', incident.mitreTechniques.length > 0 && <Chips items={incident.mitreTechniques} />],
          ]}
        />
      ),
    });
  }

  const missing = incident.findings.length - findings.length;
  // Os que ficaram de fora por serem os mais antigos de um incidente com mais alertas que a linha do tempo.
  const older = omittedFindings - missing;
  sections.push({
    key: 'alertas',
    title: 'Alertas detalhados',
    className: 'inc-alerts',
    body: (
      <>
        {older > 0 && (
          <p className="inc-note">
            <strong>
              Este documento detalha os {formatCount(findings.length)} alertas mais recentes de{' '}
              {formatCount(incident.findingCount)}.{' '}
              {plural(older, 'alerta mais antigo ficou', 'alertas mais antigos ficaram')} de fora.
            </strong>
          </p>
        )}
        <p className="inc-note">
          Cada alerta da linha do tempo, como a tela do alerta o mostra. O evento do alerta (reduzido e
          mascarado) não entra no PDF, porque pode ser grande: ele está no arquivo JSON da exportação
          (Exportar JSON).
          {missing > 0 &&
            ` ${plural(missing, 'alerta saiu', 'alertas saíram')} do servidor durante a exportação.`}
        </p>
        {findings.map((item, index) => (
          <FindingBlock key={item.detail.id} item={item} index={index} total={findings.length} />
        ))}
      </>
    ),
  });

  return sections;
}

/**
 * O PDF da exportação do incidente: a capa e as seções da tela, na mesma ordem, e cada alerta detalhado. Fica num portal
 * no `body`, fora do painel e da janela do detalhe, e só aparece na impressão (`incident-export.css`).
 */
export function IncidentExportDocument({ exported }: { exported: IncidentExport }) {
  const { incident } = exported;
  return createPortal(
    <div className="incident-doc" aria-hidden="true" data-testid="documento-do-incidente">
      <header className="inc-cover">
        <VeraxWordmark className="inc-logo" />
        <p className="inc-label">Relatório do incidente</p>
        <h1 className="inc-title">{incidentTitle(incident)}</h1>
        <p className="inc-cover-meta">
          Gerado em {formatTimestamp(exported.generatedAt)} · ID {incident.id}
        </p>
        <ul className="inc-strip">
          <li>
            Severidade <strong>{SEVERITY_STYLES[incident.severity].label}</strong>
          </li>
          <li>
            Status <strong>{INCIDENT_STATUS_LABELS[incident.status].label}</strong>
          </li>
          <li>
            Nota de risco <strong>{incident.riskScore}</strong> de 100
          </li>
          <li>{plural(incident.findingCount, 'alerta', 'alertas')}</li>
        </ul>
      </header>
      {sectionsOf(exported).map((section, index) => (
        <section key={section.key} className={`inc-section ${section.className ?? ''}`}>
          <h2>
            <span className="inc-label">{String(index + 1).padStart(2, '0')}</span>
            {section.title}
          </h2>
          {section.body}
        </section>
      ))}
    </div>,
    document.body,
  );
}
