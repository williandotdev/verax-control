import { agentIdOfRef, type IncidentDetail, INCIDENT_STATUSES, type IncidentStatus } from '@verax/shared';
import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { SeverityBadge } from '@/components/security/severity-badge';
import { Timeline } from '@/components/security/timeline';
import { SelectField } from '@/components/ui/select-field';
import { FINDING_SOURCE_LABELS, findingOriginId } from '@/features/findings/labels';
import { GuidanceSection } from '@/features/incidents/guidance';
import {
  IncidentHistorySection,
  ResolutionSummary,
  ResolveDialog,
} from '@/features/incidents/incident-history';
import { IncidentStatusBadge } from '@/features/incidents/incident-status-badge';
import { IncidentExportSection } from '@/features/incidents/incident-export-section';
import { selectionSearch } from '@/features/detections/url-state';
import {
  useDetachFinding,
  useIncidentAssignees,
  useUpdateIncident,
} from '@/features/incidents/incidents-api';
import { FindingStatusBadge } from '@/features/findings/finding-status-badge';
import { Button } from '@/components/ui/button';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import { TACTIC_LABELS } from '@/features/reports/labels';
import {
  incidentRecommendation,
  incidentSummary,
  incidentTitle,
  parseKeys,
} from '@/features/incidents/narrative';
import { OriginRemediations } from '@/features/remediation/origin-remediations';
import { useMe } from '@/features/session/session';
import { errorMessage } from '@/lib/errors';
import { formatRelative, plural } from '@/lib/format';

const NO_ASSIGNEE = '';

/**
 * Detalhe do incidente (T7.9), na janela do detalhe da tela Detecções (`detail-modal.tsx`): severidade, status e nota, o
 * resumo em português com o primeiro passo, o tratamento (status e responsável; concluir pede a observação), o histórico
 * com os comentários (08/12/2026), a linha do tempo dos alertas (cada um abre na mesma janela; para quem opera, "Editar
 * alertas do incidente" dá a cada um "Remover do incidente"), os ativos e o MITRE. Numa coluna só, a mesma no celular, onde
 * a janela ocupa a tela. No fim, "Exportar" (17/12/2026): o incidente inteiro em PDF e em JSON, com cada alerta detalhado.
 */
export function IncidentDetailView({
  incident,
  canWrite,
  canGuide = false,
}: {
  incident: IncidentDetail;
  canWrite: boolean;
  /** A equipe da Verax registra a orientação do incidente crítico (`GUIDANCE_PERMISSION`). */
  canGuide?: boolean;
}) {
  const [params] = useSearchParams();
  const { data: me } = useMe();
  const keys = parseKeys(incident.keys);
  const assets: [string, string[]][] = [
    // Nos alertas das instâncias, a origem é o agente do Wazuh (`agente 001`).
    [
      incident.accounts.some((origin) => agentIdOfRef(origin) !== null) ? 'Contas e agentes' : 'Contas',
      incident.accounts.map(findingOriginId),
    ],
    ['Recursos', incident.resources],
    ['Usuários', keys.user ?? []],
    ['Chaves de acesso', keys.key ?? []],
    ['IPs de origem', keys.ip ?? []],
  ];

  const mitre = incident.mitreTactics.length + incident.mitreTechniques.length > 0;
  // R-06: a linha do tempo é a única lista dos alertas. "Remover do incidente" vira uma ação de cada item, depois de
  // "Editar alertas do incidente": só para quem opera, no incidente não resolvido; o último alerta não sai.
  const canEdit = canWrite && incident.status !== 'resolved';
  const [editingAsked, setEditing] = useState(false);
  const editing = canEdit && editingAsked;
  const last = incident.findings.length <= 1;
  const detach = useDetachFinding(incident.id);
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <SeverityBadge severity={incident.severity} />
        <IncidentStatusBadge status={incident.status} />
        <span>
          Nota de risco <strong className="text-foreground">{incident.riskScore}</strong> de 100
        </span>
        <span>· primeiro alerta {formatRelative(incident.firstSeenAt)}</span>
        <span>· último alerta {formatRelative(incident.lastSeenAt)}</span>
        {incident.createdBy && <span>· confirmado por {incident.createdBy.name}</span>}
      </div>

      <section data-tour="incidente-resumo" aria-labelledby="incidente-resumo" className="space-y-2">
        <h3 id="incidente-resumo" className="text-sm font-semibold">
          Resumo
        </h3>
        <p className="text-sm leading-relaxed">{incidentSummary(incident)}</p>
        <p className="rounded-field border bg-foreground/[0.03] p-3 text-sm">
          <strong>Primeiro passo:</strong> {incidentRecommendation(incident)}
        </p>
      </section>

      <GuidanceSection incidentId={incident.id} canGuide={canGuide} />

      <StatusAndAssignee incident={incident} canWrite={canWrite} />

      <IncidentHistorySection incident={incident} canWrite={canWrite} />

      {me && (
        <OriginRemediations
          me={me}
          origin={{ kind: 'incident', id: incident.id, label: incidentTitle(incident).slice(0, 500) }}
          defaultTitle={incidentTitle(incident)}
        />
      )}

      <section aria-labelledby="incidente-linha-do-tempo" className="space-y-3">
        <h3 id="incidente-linha-do-tempo" className="text-sm font-semibold">
          Linha do tempo ({plural(incident.findingCount, 'alerta', 'alertas')})
        </h3>
        {editing && last && (
          <p className="text-xs text-muted-foreground">
            O incidente precisa de pelo menos um alerta. Para encerrá-lo, mude o status para resolvido.
          </p>
        )}
        <Timeline
          className="ml-2"
          events={incident.findings.map((finding) => ({
            id: finding.id,
            at: finding.occurredAt,
            title: finding.title,
            description: finding.eventName ?? undefined,
            severity: finding.severity,
            source: [finding.actor.user ?? finding.actor.ip, FINDING_SOURCE_LABELS[finding.source]]
              .filter(Boolean)
              .join(' · '),
            badge: <FindingStatusBadge status={finding.status} />,
            href: selectionSearch(params, { kind: 'finding', id: finding.id }),
            action:
              editing && !last ? (
                <Button
                  variant="ghost"
                  size="sm"
                  className="max-sm:min-h-11"
                  disabled={detach.isPending}
                  onClick={() => detach.mutate(finding.id)}
                >
                  Remover do incidente<span className="sr-only">: {finding.title}</span>
                </Button>
              ) : undefined,
          }))}
        />
        {canEdit && (
          <Button
            variant="secondary"
            size="sm"
            className="max-sm:min-h-11"
            aria-pressed={editing}
            onClick={() => setEditing(!editing)}
          >
            {editing ? 'Concluir a edição dos alertas' : 'Editar alertas do incidente'}
          </Button>
        )}
        {detach.error && (
          <p role="alert" className="text-sm text-critical-text">
            {errorMessage(detach.error)}
          </p>
        )}
      </section>

      <section aria-labelledby="incidente-ativos" className="space-y-2">
        <h3 id="incidente-ativos" className="text-sm font-semibold">
          Ativos envolvidos
        </h3>
        <dl className="space-y-2 text-sm">
          {assets
            .filter(([, values]) => values.length > 0)
            .map(([label, values]) => (
              <div key={label}>
                <dt className="text-xs text-muted-foreground">{label}</dt>
                {values.map((value) => (
                  <dd key={value} className="break-all font-mono text-xs">
                    {value}
                  </dd>
                ))}
              </div>
            ))}
        </dl>
      </section>

      {mitre && (
        <section aria-labelledby="incidente-mitre" className="space-y-1">
          <h3 id="incidente-mitre" className="text-sm font-semibold">
            MITRE ATT&CK
          </h3>
          <p className="text-xs text-muted-foreground">Táticas</p>
          <ul className="mb-2 flex flex-wrap gap-1.5">
            {incident.mitreTactics.map((tactic) => (
              <li key={tactic} className="rounded border px-2 py-0.5 text-xs">
                {TACTIC_LABELS[tactic] ?? tactic}
              </li>
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">Técnicas</p>
          <ul className="flex flex-wrap gap-1.5">
            {incident.mitreTechniques.map((technique) => (
              <li key={technique} className="rounded border px-2 py-0.5 font-mono text-xs">
                {technique}
              </li>
            ))}
          </ul>
        </section>
      )}

      <IncidentExportSection incident={incident} />
    </>
  );
}

function StatusAndAssignee({ incident, canWrite }: { incident: IncidentDetail; canWrite: boolean }) {
  const assignees = useIncidentAssignees(canWrite);
  const update = useUpdateIncident(incident.id);
  // Concluir (resolvido) abre a janela da observação; os outros status mudam na hora.
  const [resolving, setResolving] = useState(false);

  return (
    <section
      aria-labelledby="incidente-tratamento"
      className="space-y-2 rounded-field border p-3 max-md:[&_select]:h-11"
    >
      <h3 id="incidente-tratamento" className="text-sm font-semibold">
        Tratamento
      </h3>
      {canWrite ? (
        <div className="space-y-3">
          <SelectField
            label="Status"
            value={incident.status}
            onChange={(value) => {
              if (value === 'resolved') setResolving(true);
              else update.mutate({ status: value as IncidentStatus });
            }}
            options={INCIDENT_STATUSES.map((value) => ({
              value,
              label: INCIDENT_STATUS_LABELS[value].label,
            }))}
          />
          {incident.status !== 'resolved' && (
            <Button
              variant="secondary"
              size="sm"
              className="max-sm:min-h-11"
              onClick={() => setResolving(true)}
            >
              Concluir incidente
            </Button>
          )}
          <ResolveDialog incident={incident} open={resolving} onOpenChange={setResolving} />
          <SelectField
            label="Responsável"
            value={incident.assignee?.id ?? NO_ASSIGNEE}
            onChange={(value) => update.mutate({ assigneeId: value === NO_ASSIGNEE ? null : value })}
            options={[
              { value: NO_ASSIGNEE, label: 'Ninguém' },
              ...(assignees.data ?? (incident.assignee ? [incident.assignee] : [])).map((person) => ({
                value: person.id,
                label: person.name,
              })),
            ]}
          />
          {update.isPending && (
            <p role="status" className="text-xs text-muted-foreground">
              Salvando…
            </p>
          )}
          {update.error && (
            <p role="alert" className="text-sm text-critical-text">
              {errorMessage(update.error)}
            </p>
          )}
          {incident.status === 'resolved' && <ResolutionSummary incidentId={incident.id} />}
        </div>
      ) : (
        <>
          <dl className="space-y-1 text-sm">
            <div className="flex justify-between gap-3">
              <dt className="text-muted-foreground">Status</dt>
              <dd>{INCIDENT_STATUS_LABELS[incident.status].label}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-muted-foreground">Responsável</dt>
              <dd>{incident.assignee?.name ?? 'Ninguém'}</dd>
            </div>
          </dl>
          {incident.status === 'resolved' && <ResolutionSummary incidentId={incident.id} />}
        </>
      )}
    </section>
  );
}
