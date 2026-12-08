import {
  INCIDENT_NOTE_MAX,
  type IncidentChange,
  type IncidentDetail,
  type IncidentEvent,
  isIncidentStatus,
  RESOLUTION_NOTE_REQUIRED_CODE,
} from '@verax/shared';
import { type FormEvent, useId, useState } from 'react';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Textarea } from '@/components/ui/field';
import { INCIDENT_STATUS_LABELS } from '@/features/incidents/labels';
import { ApiRequestError } from '@/lib/api-client';
import { errorMessage } from '@/lib/errors';
import { formatTimestamp, plural } from '@/lib/format';
import { useAddIncidentComment, useIncidentHistory, useUpdateIncident } from './incidents-api';

/**
 * Histórico e comentários do incidente, e a observação obrigatória ao concluir (08/12/2026; contrato em
 * `@verax/shared`, `incident-history.ts`). O histórico vem de rota própria: num nó de antes (404) a seção avisa que ele
 * chega com a atualização, e concluir fica para depois dela (o nó de antes recusa o pedido com a observação).
 */

/** O nó ainda não tem o histórico (rota nova): 404 na leitura. */
function historyMissing(error: unknown): boolean {
  return error instanceof ApiRequestError && error.status === 404;
}

function statusLabel(value: string | null): string {
  return isIncidentStatus(value) ? INCIDENT_STATUS_LABELS[value].label : '—';
}

function changeText(change: IncidentChange): string {
  return change.field === 'status'
    ? `Status: ${statusLabel(change.from)} → ${statusLabel(change.to)}`
    : `Responsável: ${change.from ?? 'Ninguém'} → ${change.to ?? 'Ninguém'}`;
}

/** O título de cada evento, em português. */
function eventTitle(event: IncidentEvent): string {
  const count = event.findingCount ?? 0;
  switch (event.kind) {
    case 'created':
      return event.findingCount === null
        ? 'Incidente confirmado'
        : `Incidente confirmado com ${plural(count, 'alerta', 'alertas')}`;
    case 'status':
      return 'Status alterado';
    case 'assigned':
      return 'Responsável alterado';
    case 'findings_added':
      return `${plural(count, 'alerta adicionado', 'alertas adicionados')}${event.bulk ? ' pela triagem em massa' : ''}`;
    case 'findings_removed':
      return `${plural(count, 'alerta removido', 'alertas removidos')}${event.bulk ? ' ao desfazer a triagem em massa' : ''}`;
    case 'comment':
      return 'Comentário';
    case 'resolved':
      if (event.bulk) return 'Incidente concluído ao desfazer a triagem em massa';
      return event.derived
        ? 'Incidente concluído (antes do histórico, sem observação)'
        : 'Incidente concluído';
    case 'reopened':
      return 'Incidente reaberto';
    case 'guidance':
      return 'Orientação da Verax registrada';
  }
}

/** Quem fez: a pessoa, ou o que se sabe dela. */
function actorText(event: IncidentEvent): string {
  if (event.actor) return event.actor.name;
  return event.derived ? 'Quem fez não ficou registrado' : 'Sistema';
}

function EventItem({ event }: { event: IncidentEvent }) {
  // Na confirmação, o responsável escolhido; no resto, a mudança de status e de responsável.
  const changes =
    event.kind === 'created' ? event.changes.filter((change) => change.to !== null) : event.changes;
  return (
    <li data-event={event.kind} className="rounded-field border p-3 text-sm">
      <p className="text-xs text-muted-foreground">
        <time dateTime={event.at}>{formatTimestamp(event.at)}</time> · {actorText(event)}
      </p>
      <p className="font-medium">{eventTitle(event)}</p>
      {changes.length > 0 && (
        <ul className="text-muted-foreground">
          {changes.map((change) => (
            <li key={change.field} className="break-words">
              {event.kind === 'created' ? `Responsável: ${change.to ?? 'Ninguém'}` : changeText(change)}
            </li>
          ))}
        </ul>
      )}
      {/* O texto da orientação já aparece inteiro no bloco do prazo, mais acima: aqui fica só o registro. */}
      {event.note && event.kind !== 'guidance' && (
        <p className="mt-1 whitespace-pre-wrap break-words">
          {event.kind === 'resolved' && <span className="font-medium">Observação: </span>}
          {event.note}
        </p>
      )}
    </li>
  );
}

/**
 * A seção "Histórico" do detalhe: o que aconteceu no incidente, do mais antigo ao mais recente, e, para quem opera no
 * incidente aberto ou em análise, o comentário.
 */
export function IncidentHistorySection({
  incident,
  canWrite,
}: {
  incident: IncidentDetail;
  canWrite: boolean;
}) {
  const history = useIncidentHistory(incident.id);
  const resolved = incident.status === 'resolved';
  return (
    <section aria-labelledby="incidente-historico" className="space-y-3">
      <h3 id="incidente-historico" className="text-sm font-semibold">
        Histórico
      </h3>
      {history.isPending ? (
        <p role="status" className="text-sm text-muted-foreground">
          Carregando o histórico…
        </p>
      ) : history.isError ? (
        historyMissing(history.error) ? (
          <p className="text-sm text-muted-foreground">
            O histórico e os comentários chegam com a atualização do servidor deste cliente.
          </p>
        ) : (
          <div className="space-y-2">
            <p role="alert" className="text-sm text-critical-text">
              {errorMessage(history.error)}
            </p>
            <Button variant="secondary" size="sm" onClick={() => void history.refetch()}>
              Tentar de novo
            </Button>
          </div>
        )
      ) : (
        <>
          {history.data.truncated && (
            <p className="text-xs text-muted-foreground">Mostrando os eventos mais recentes.</p>
          )}
          <ol aria-label="Eventos do incidente" className="space-y-2">
            {history.data.items.map((event) => (
              <EventItem key={event.id} event={event} />
            ))}
          </ol>
          {canWrite &&
            (resolved ? (
              <p className="text-xs text-muted-foreground">Para comentar, reabra o incidente.</p>
            ) : (
              <CommentForm incidentId={incident.id} />
            ))}
        </>
      )}
    </section>
  );
}

function CommentForm({ incidentId }: { incidentId: string }) {
  const id = useId();
  const [body, setBody] = useState('');
  const add = useAddIncidentComment(incidentId);
  const text = body.trim();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!text) return;
    add.mutate(text, { onSuccess: () => setBody('') });
  };
  return (
    <form onSubmit={submit} className="space-y-2">
      <label htmlFor={id} className="text-sm font-medium">
        Novo comentário
      </label>
      <Textarea
        id={id}
        placeholder="O que foi feito, o que se descobriu, o próximo passo"
        value={body}
        maxLength={INCIDENT_NOTE_MAX}
        rows={3}
        onChange={(event) => setBody(event.target.value)}
        aria-invalid={add.error ? true : undefined}
      />
      {add.error && (
        <p role="alert" className="text-sm text-critical-text">
          {errorMessage(add.error)}
        </p>
      )}
      <Button
        type="submit"
        size="sm"
        variant="secondary"
        className="max-sm:min-h-11"
        disabled={add.isPending || !text}
      >
        {add.isPending ? 'Comentando…' : 'Comentar'}
      </Button>
    </form>
  );
}

/** A conclusão do incidente resolvido, no tratamento: quem concluiu, quando e a observação. */
export function ResolutionSummary({ incidentId }: { incidentId: string }) {
  const history = useIncidentHistory(incidentId);
  const resolution = history.data?.resolution;
  if (!resolution) return null;
  return (
    <div className="space-y-1 rounded-field border bg-foreground/[0.03] p-3 text-sm">
      <p className="text-xs text-muted-foreground">
        Concluído em {formatTimestamp(resolution.at)}
        {resolution.by ? ` por ${resolution.by.name}` : ''}
      </p>
      {resolution.note ? (
        <p className="whitespace-pre-wrap break-words">
          <span className="font-medium">Observação: </span>
          {resolution.note}
        </p>
      ) : (
        <p className="text-muted-foreground">
          {resolution.bulk
            ? 'Concluído ao desfazer a triagem em massa, sem observação.'
            : 'Concluído antes do histórico, sem observação.'}
        </p>
      )}
    </div>
  );
}

/**
 * "Concluir incidente": a janela que pede a observação antes de marcar como resolvido. O botão fica desligado enquanto
 * a observação estiver vazia; a API recusa a conclusão sem ela de todo jeito.
 */
export function ResolveDialog({
  incident,
  open,
  onOpenChange,
}: {
  incident: IncidentDetail;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const id = useId();
  const [note, setNote] = useState('');
  const update = useUpdateIncident(incident.id);
  const history = useIncidentHistory(incident.id);
  // Num nó de antes, o pedido com a observação seria recusado: concluir espera a atualização dele.
  const legacy = history.isError && historyMissing(history.error);
  const text = note.trim();
  const close = (next: boolean) => {
    onOpenChange(next);
    if (!next) {
      setNote('');
      update.reset();
    }
  };
  const confirm = () => {
    if (!text || legacy) return;
    update.mutate({ status: 'resolved', note: text }, { onSuccess: () => close(false) });
  };
  const error = update.error
    ? update.error instanceof ApiRequestError && update.error.code === RESOLUTION_NOTE_REQUIRED_CODE
      ? 'Escreva a observação para concluir.'
      : errorMessage(update.error)
    : null;
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={close}
      title="Concluir incidente"
      description="O incidente fica como resolvido. Registre o que foi feito e por que ele pode ser encerrado: a observação fica no histórico."
      confirmLabel="Concluir incidente"
      busyLabel="Concluindo…"
      busy={update.isPending}
      error={error}
      confirmDisabled={!text || legacy}
      onConfirm={confirm}
    >
      <div className="space-y-1">
        <label htmlFor={id} className="text-sm font-medium">
          Observação (obrigatória)
        </label>
        <Textarea
          id={id}
          value={note}
          maxLength={INCIDENT_NOTE_MAX}
          rows={4}
          required
          aria-required
          onChange={(event) => setNote(event.target.value)}
          aria-invalid={error ? true : undefined}
        />
        <p className="text-xs text-muted-foreground">
          {legacy
            ? 'O servidor deste cliente ainda não registra a observação. Concluir fica disponível depois da atualização dele.'
            : `Até ${INCIDENT_NOTE_MAX.toLocaleString('pt-BR')} caracteres.`}
        </p>
      </div>
    </ConfirmDialog>
  );
}
