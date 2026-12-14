import type { DetectionAiStatus, TriageAiPanelEvent } from '@verax/shared';
import { useQueryClient } from '@tanstack/react-query';
import { ShieldAlert, Sparkles } from 'lucide-react';
import { type FormEvent, useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { TextAreaField } from '@/features/admin/admin-ui';
import { AI_ERROR_TEXT } from '@/features/detection-ai/chat-text';
import { requestErrorCode } from '@/features/detection-ai/detection-ai-api';
import {
  loadTriage,
  mergeRefs,
  saveTriage,
  streamTriageAi,
  TRIAGE_AI_STATUS_KEY,
  TRIAGE_QUESTION,
  TRIAGE_STORAGE_PREFIX,
  type TriageConversation,
  type TriageRefs,
  type TriageShown,
  type TriageTurn,
  triageMessages,
  useTriageAiStatus,
} from '@/features/detection-ai/triage-ai-api';
import {
  shortRef,
  suggestedReason,
  triageCardTitle,
  triageSegments,
} from '@/features/detection-ai/triage-text';
import { useMe } from '@/features/session/session';
import { addPending, INCIDENT_ACTIONS, scopeOfProposal, sumPending } from './bulk';
import { SeverityCounts } from './case-badges';
import type { OpenItem } from './case-list';
import { useCasesContext } from './cases-context';
import { alertCount } from './labels';

const LINK =
  'rounded-sm font-medium text-primary underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring';

/**
 * A triagem com IA na tela Casos (pedido do responsável de 14/12/2026): a IA lê os casos ativos, liga os que parecem o
 * mesmo fato e sugere o que fazer, com cartões. "Aplicar" abre a confirmação da triagem em massa já preenchida: nada muda
 * sem a pessoa confirmar ali, e dá para desfazer. Aparece só com a IA ligada para o cliente (a mesma da tela "Casos de
 * uso"); o nó de antes (404) e a IA desligada não mostram nada.
 */
export function TriageAiBar({ onOpen }: { onOpen: OpenItem }) {
  const { data: me } = useMe();
  const { mode, loading } = useCasesContext();
  const scope = me?.scopeTenantId ?? null;
  const status = useTriageAiStatus(scope !== null && !loading && mode !== 'off');
  if (scope === null || status.data?.enabled !== true) return null;
  return <TriageAiPanel key={scope} scope={scope} status={status.data} onOpen={onOpen} />;
}

function TriageAiPanel({
  scope,
  status,
  onOpen,
}: {
  scope: string;
  status: DetectionAiStatus;
  onOpen: OpenItem;
}) {
  const queryClient = useQueryClient();
  const key = `${TRIAGE_STORAGE_PREFIX}${scope}`;
  const [conversation, setConversation] = useState<TriageConversation>(() => loadTriage(key));
  const { turns, refs } = conversation;
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [limitSeen, setLimitSeen] = useState(false);
  const limit = status.limitReached || limitSeen;
  const abort = useRef<AbortController | null>(null);

  useEffect(() => saveTriage(key, conversation), [key, conversation]);
  useEffect(() => () => abort.current?.abort(), []);

  const update = (change: (turn: TriageTurn) => TriageTurn) =>
    setConversation((current) => {
      const last = current.turns.at(-1);
      return last?.role === 'assistant'
        ? { ...current, turns: [...current.turns.slice(0, -1), change(last)] }
        : current;
    });
  const refreshStatus = () => void queryClient.invalidateQueries({ queryKey: [...TRIAGE_AI_STATUS_KEY] });
  const onEvent = (event: TriageAiPanelEvent) => {
    switch (event.type) {
      case 'refs':
        setConversation((current) => ({ ...current, refs: mergeRefs(current.refs, event) }));
        return;
      case 'text':
        update((turn) => ({ ...turn, text: turn.text + event.text }));
        return;
      case 'proposal':
        update((turn) => ({
          ...turn,
          proposals: [...turn.proposals, { id: event.id, proposal: event.proposal, applied: false }],
        }));
        return;
      case 'proposal_rejected':
        update((turn) => ({ ...turn, rejected: turn.rejected + 1 }));
        return;
      case 'done':
        update((turn) => ({
          ...turn,
          stop: event.stopReason === 'refusal' || event.stopReason === 'max_tokens' ? event.stopReason : null,
        }));
        if (event.limitReached) {
          setLimitSeen(true);
          refreshStatus();
        }
        return;
      case 'error':
        update((turn) => ({ ...turn, error: event.code }));
        if (event.code === 'limit_reached') setLimitSeen(true);
        if (event.code === 'ai_disabled' || event.code === 'limit_reached') refreshStatus();
    }
  };

  const ask = async (question: string) => {
    const text = question.trim();
    if (text.length === 0 || busy || limit) return;
    const asked: TriageTurn = { role: 'user', text, proposals: [], rejected: 0, error: null, stop: null };
    const next = [...turns, asked];
    const answer: TriageTurn = {
      role: 'assistant',
      text: '',
      proposals: [],
      rejected: 0,
      error: null,
      stop: null,
    };
    setConversation((current) => ({ ...current, turns: [...next, answer] }));
    setDraft('');
    setBusy(true);
    const controller = new AbortController();
    abort.current = controller;
    try {
      await streamTriageAi(triageMessages(next), onEvent, controller.signal);
    } catch (error) {
      if (!controller.signal.aborted) onEvent({ type: 'error', code: requestErrorCode(error) });
    } finally {
      abort.current = null;
      setBusy(false);
    }
  };
  const send = (event: FormEvent) => {
    event.preventDefault();
    void ask(draft);
  };
  const markApplied = (turnIndex: number, id: string) =>
    setConversation((current) => ({
      ...current,
      turns: current.turns.map((turn, index) =>
        index === turnIndex
          ? {
              ...turn,
              proposals: turn.proposals.map((item) => (item.id === id ? { ...item, applied: true } : item)),
            }
          : turn,
      ),
    }));

  return (
    <Card aria-labelledby="ia-triagem" aria-busy={busy} className="space-y-3 p-4">
      <CardHeader className="mb-0 items-center">
        <CardTitle id="ia-triagem" className="flex items-center gap-2">
          <Sparkles aria-hidden="true" className="size-4" />
          Triagem com IA
        </CardTitle>
        {turns.length > 0 && !busy && (
          <Button
            size="sm"
            variant="ghost"
            className="max-md:h-11"
            onClick={() => setConversation({ turns: [], refs: { cases: {}, incidents: {} } })}
          >
            Limpar
          </Button>
        )}
      </CardHeader>
      {turns.length === 0 && (
        <p className="text-sm text-muted-foreground">
          A IA lê os casos ativos, liga os que parecem o mesmo fato e sugere o que fazer. Nada muda sem você
          confirmar.
        </p>
      )}
      {turns.length > 0 && (
        <ol aria-label="Triagem com IA: conversa" className="max-h-[32rem] space-y-3 overflow-y-auto pr-1">
          {turns.map((turn, index) => (
            <li key={index} className={turn.role === 'user' ? 'flex justify-end' : 'space-y-2'}>
              {turn.role === 'user' ? (
                <p className="max-w-[85%] rounded-field bg-primary/10 px-3 py-2 text-sm whitespace-pre-wrap">
                  {turn.text}
                </p>
              ) : (
                <TriageAnswer
                  turn={turn}
                  refs={refs}
                  pending={busy && index === turns.length - 1}
                  onOpen={onOpen}
                  onApplied={(id) => markApplied(index, id)}
                />
              )}
            </li>
          ))}
        </ol>
      )}
      {limit ? (
        <p role="status" className="text-sm text-critical-text">
          {AI_ERROR_TEXT.limit_reached} A Verax pode aumentar o limite.
        </p>
      ) : turns.length === 0 ? (
        <Button size="sm" className="max-md:h-11" disabled={busy} onClick={() => void ask(TRIAGE_QUESTION)}>
          <Sparkles aria-hidden />
          Analisar casos ativos
        </Button>
      ) : (
        <form onSubmit={send} className="space-y-2">
          <TextAreaField
            label="Continuar a conversa"
            value={draft}
            rows={2}
            maxLength={4000}
            placeholder="Por que ligar esses casos?"
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }
            }}
          />
          <div className="flex flex-wrap gap-2">
            <Button
              type="submit"
              size="sm"
              className="max-md:h-11"
              disabled={busy || draft.trim().length === 0}
            >
              Enviar
            </Button>
            {!busy && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                className="max-md:h-11"
                onClick={() => void ask(TRIAGE_QUESTION)}
              >
                Analisar de novo
              </Button>
            )}
            {busy && (
              <Button
                type="button"
                size="sm"
                variant="secondary"
                className="max-md:h-11"
                onClick={() => abort.current?.abort()}
              >
                Parar
              </Button>
            )}
          </div>
        </form>
      )}
    </Card>
  );
}

function TriageAnswer({
  turn,
  refs,
  pending,
  onOpen,
  onApplied,
}: {
  turn: TriageTurn;
  refs: TriageRefs;
  pending: boolean;
  onOpen: OpenItem;
  onApplied: (id: string) => void;
}) {
  return (
    <div className="space-y-2 text-sm" aria-busy={pending}>
      {turn.text.length > 0 && <AnswerText text={turn.text} refs={refs} onOpen={onOpen} />}
      {pending && turn.text.length === 0 && <p className="text-muted-foreground">Lendo os casos…</p>}
      {turn.proposals.length > 0 && (
        <ul aria-label="Sugestões da IA" className="space-y-2">
          {turn.proposals.map((item) => (
            <ProposalCard key={item.id} item={item} onOpen={onOpen} onApplied={() => onApplied(item.id)} />
          ))}
        </ul>
      )}
      {turn.rejected > 0 && (
        <p className="text-xs text-muted-foreground">
          {turn.rejected === 1
            ? 'Uma sugestão foi descartada na conferência.'
            : `${turn.rejected} sugestões foram descartadas na conferência.`}
        </p>
      )}
      {turn.stop === 'refusal' && <p className="text-xs text-muted-foreground">{AI_ERROR_TEXT.refused}</p>}
      {turn.stop === 'max_tokens' && (
        <p className="text-xs text-muted-foreground">A resposta foi cortada por tamanho.</p>
      )}
      {turn.error !== null && (
        <p role="alert" className="text-xs text-critical-text">
          {AI_ERROR_TEXT[turn.error]}
        </p>
      )}
    </div>
  );
}

/** O texto da IA, com cada caso e incidente citado virando um link que abre o detalhe no lugar. */
function AnswerText({ text, refs, onOpen }: { text: string; refs: TriageRefs; onOpen: OpenItem }) {
  return (
    <p className="whitespace-pre-wrap">
      {triageSegments(text, refs).map((segment, index) => {
        if (segment.kind === 'text') return <span key={index}>{segment.text}</span>;
        if (segment.kind === 'case') {
          return (
            <CaseLink
              key={index}
              id={segment.id}
              title={segment.title}
              refText={segment.ref}
              onOpen={onOpen}
            />
          );
        }
        return <IncidentLink key={index} id={segment.id} refText={segment.ref} onOpen={onOpen} />;
      })}
    </p>
  );
}

function CaseLink({
  id,
  title,
  refText,
  onOpen,
}: {
  id: string;
  title: string;
  refText: string;
  onOpen: OpenItem;
}) {
  return (
    <button
      type="button"
      className={LINK}
      onClick={(event) => onOpen({ kind: 'case', id }, event.currentTarget)}
    >
      {title} <span className="font-normal text-muted-foreground">{shortRef(refText)}</span>
    </button>
  );
}

function IncidentLink({ id, refText, onOpen }: { id: string; refText: string; onOpen: OpenItem }) {
  return (
    <button
      type="button"
      className={LINK}
      onClick={(event) => onOpen({ kind: 'incident', id }, event.currentTarget)}
    >
      incidente {shortRef(refText)}
    </button>
  );
}

function ProposalCard({
  item,
  onOpen,
  onApplied,
}: {
  item: TriageShown;
  onOpen: OpenItem;
  onApplied: () => void;
}) {
  const { canTriage, canPromote, openBulk } = useCasesContext();
  const { proposal } = item;
  const canApply = canTriage && (canPromote || !INCIDENT_ACTIONS.includes(proposal.action));
  const pending = sumPending(addPending(proposal.cases.map((entry) => entry.pending)));
  const apply = () =>
    openBulk({
      kind: 'scope',
      scope: scopeOfProposal(proposal),
      action: proposal.action,
      preset: {
        ...(proposal.closeReason !== null && { closeReason: proposal.closeReason }),
        ...(proposal.incident !== null && { incidentId: proposal.incident.id }),
        reason: suggestedReason(proposal.rationale),
      },
      onAccepted: onApplied,
    });
  return (
    <li className="space-y-2 rounded-field border border-border p-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="font-medium break-words">{triageCardTitle(proposal)}</p>
          <p className="text-xs text-muted-foreground">
            {pending === 0 ? 'Nada pendente agora' : `${alertCount(pending)} pendentes`}
          </p>
        </div>
        {item.applied ? (
          <p role="status" className="text-sm font-medium text-muted-foreground">
            Aplicada
          </p>
        ) : (
          canApply && (
            <Button size="sm" className="max-md:h-11" onClick={apply}>
              Aplicar
            </Button>
          )
        )}
      </div>
      {proposal.incident !== null && (
        <p className="text-xs">
          No <IncidentLink id={proposal.incident.id} refText={proposal.incident.ref} onOpen={onOpen} />
        </p>
      )}
      <ul aria-label="Casos da sugestão" className="space-y-1">
        {proposal.cases.map((entry) => (
          <li key={entry.id} className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <CaseLink id={entry.id} title={entry.title} refText={entry.ref} onOpen={onOpen} />
            <SeverityCounts counts={entry.pending} />
            {entry.protected && (
              <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                <ShieldAlert aria-hidden className="size-3.5" />
                Item protegido
              </span>
            )}
          </li>
        ))}
      </ul>
      <p className="text-xs break-words text-muted-foreground">{proposal.rationale}</p>
    </li>
  );
}
