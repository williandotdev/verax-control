import {
  type DetectionAiErrorCode,
  type DetectionAiEvent,
  type DetectionAiProposal,
  type DetectionAiStatus,
} from '@verax/shared';
import { useQueryClient } from '@tanstack/react-query';
import { Sparkles } from 'lucide-react';
import { type FormEvent, useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { TextAreaField } from '@/features/admin/admin-ui';
import { ApiRequestError } from '@/lib/api-client';
import {
  type ChatTurn,
  DETECTION_AI_STATUS_KEY,
  messagesForRequest,
  type ShownProposal,
  streamDetectionAiChat,
} from './detection-ai-api';
import {
  AI_ERROR_TEXT,
  loadTurns,
  MAX_TURNS,
  type ProposalLabels,
  proposalText,
  STORAGE_PREFIX,
} from './chat-text';

/** A recusa do servidor do cliente antes do fluxo (404: o servidor de antes; o resto, como na API). */
function errorCodeOf(error: unknown): DetectionAiErrorCode {
  if (!(error instanceof ApiRequestError)) return 'unavailable';
  if (error.status === 404) return 'ai_disabled';
  if (error.status === 400 || error.status === 413) return 'invalid_request';
  if (error.status === 429) return 'rate_limited';
  return 'unavailable';
}

/**
 * A barra de conversa com a IA na tela "Casos de uso" (pedido do responsável de 09/12/2026). A pessoa pergunta; a IA
 * responde e propõe, em cartões. "Implementar" abre o formulário de sempre já preenchido (`onImplement`): nada muda sem a
 * pessoa confirmar ali. O caso novo vira pedido à Verax, só do administrador do cliente (`canRequestCase`).
 */
export function AiChatBar({
  status,
  storageKey,
  canRequestCase,
  labels,
  onImplement,
}: {
  status: DetectionAiStatus;
  /** A conversa é por cliente (a aba guarda uma por cliente da sessão). */
  storageKey: string;
  canRequestCase: boolean;
  labels: ProposalLabels;
  onImplement: (proposal: DetectionAiProposal) => void;
}) {
  const queryClient = useQueryClient();
  const key = `${STORAGE_PREFIX}${storageKey}`;
  const [turns, setTurns] = useState<ChatTurn[]>(() => loadTurns(key));
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  // O limite visto numa resposta vale até o status do servidor mudar (a tela remonta a barra quando ele muda).
  const [limitSeen, setLimitSeen] = useState(false);
  const limit = status.limitReached || limitSeen;
  const abort = useRef<AbortController | null>(null);

  useEffect(() => {
    try {
      window.sessionStorage.setItem(key, JSON.stringify(turns.slice(-MAX_TURNS)));
    } catch {
      // Sem espaço na aba: a conversa segue só na tela.
    }
  }, [key, turns]);
  useEffect(() => () => abort.current?.abort(), []);

  const update = (change: (turn: ChatTurn) => ChatTurn) =>
    setTurns((current) => {
      const last = current.at(-1);
      return last?.role === 'assistant' ? [...current.slice(0, -1), change(last)] : current;
    });
  const onEvent = (event: DetectionAiEvent) => {
    switch (event.type) {
      case 'text':
        update((turn) => ({ ...turn, text: turn.text + event.text }));
        return;
      case 'proposal':
        update((turn) => ({
          ...turn,
          proposals: [...turn.proposals, { id: event.id, proposal: event.proposal }],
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
          void queryClient.invalidateQueries({ queryKey: [...DETECTION_AI_STATUS_KEY] });
        }
        return;
      case 'error':
        update((turn) => ({ ...turn, error: event.code }));
        if (event.code === 'limit_reached') setLimitSeen(true);
        if (event.code === 'ai_disabled' || event.code === 'limit_reached') {
          void queryClient.invalidateQueries({ queryKey: [...DETECTION_AI_STATUS_KEY] });
        }
    }
  };

  const send = async (event: FormEvent) => {
    event.preventDefault();
    const text = draft.trim();
    if (text.length === 0 || busy || limit) return;
    const asked: ChatTurn = { role: 'user', text, proposals: [], rejected: 0, error: null, stop: null };
    const next = [...turns, asked];
    const answer: ChatTurn = {
      role: 'assistant',
      text: '',
      proposals: [],
      rejected: 0,
      error: null,
      stop: null,
    };
    setTurns([...next, answer]);
    setDraft('');
    setBusy(true);
    const controller = new AbortController();
    abort.current = controller;
    try {
      await streamDetectionAiChat(messagesForRequest(next), onEvent, controller.signal);
    } catch (error) {
      if (!controller.signal.aborted) {
        onEvent({ type: 'error', code: errorCodeOf(error) });
      }
    } finally {
      abort.current = null;
      setBusy(false);
    }
  };

  return (
    <Card aria-labelledby="ia-casos" className="space-y-3">
      <CardHeader className="mb-0">
        <CardTitle id="ia-casos" className="flex items-center gap-2">
          <Sparkles aria-hidden="true" className="size-4" />
          Conversar com a IA
        </CardTitle>
        {turns.length > 0 && !busy && (
          <Button size="sm" variant="ghost" onClick={() => setTurns([])}>
            Limpar
          </Button>
        )}
      </CardHeader>
      <p className="text-sm text-muted-foreground">
        Pergunte sobre os casos de uso, peça sugestões ou descreva um caso novo. A IA só propõe: nada muda sem
        você confirmar.
      </p>
      {turns.length > 0 && (
        <ol aria-label="Conversa com a IA" className="max-h-[28rem] space-y-3 overflow-y-auto pr-1">
          {turns.map((turn, index) => (
            <li key={index} className={turn.role === 'user' ? 'flex justify-end' : 'space-y-2'}>
              {turn.role === 'user' ? (
                <p className="max-w-[85%] rounded-field bg-primary/10 px-3 py-2 text-sm whitespace-pre-wrap">
                  {turn.text}
                </p>
              ) : (
                <AssistantTurn
                  turn={turn}
                  pending={busy && index === turns.length - 1}
                  canImplement={status.canImplement}
                  canRequestCase={canRequestCase}
                  labels={labels}
                  onImplement={onImplement}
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
      ) : (
        <form onSubmit={(event) => void send(event)} className="space-y-2">
          <TextAreaField
            label="Sua pergunta"
            value={draft}
            rows={2}
            maxLength={4000}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }
            }}
          />
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy || draft.trim().length === 0}>
              Enviar
            </Button>
            {busy && (
              <Button type="button" size="sm" variant="secondary" onClick={() => abort.current?.abort()}>
                Parar
              </Button>
            )}
          </div>
        </form>
      )}
    </Card>
  );
}

function AssistantTurn({
  turn,
  pending,
  canImplement,
  canRequestCase,
  labels,
  onImplement,
}: {
  turn: ChatTurn;
  pending: boolean;
  canImplement: boolean;
  canRequestCase: boolean;
  labels: ProposalLabels;
  onImplement: (proposal: DetectionAiProposal) => void;
}) {
  return (
    <div className="space-y-2 text-sm" aria-busy={pending}>
      {turn.text.length > 0 && <p className="whitespace-pre-wrap">{turn.text}</p>}
      {pending && turn.text.length === 0 && <p className="text-muted-foreground">Pensando…</p>}
      {turn.proposals.length > 0 && (
        <ul aria-label="Propostas da IA" className="space-y-2">
          {turn.proposals.map((item) => (
            <ProposalCard
              key={item.id}
              item={item}
              canApply={item.proposal.kind === 'new_case' ? canRequestCase : canImplement}
              labels={labels}
              onImplement={onImplement}
            />
          ))}
        </ul>
      )}
      {turn.rejected > 0 && (
        <p className="text-xs text-muted-foreground">
          {turn.rejected === 1
            ? 'Uma proposta foi descartada na conferência.'
            : `${turn.rejected} propostas foram descartadas na conferência.`}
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

function ProposalCard({
  item,
  canApply,
  labels,
  onImplement,
}: {
  item: ShownProposal;
  canApply: boolean;
  labels: ProposalLabels;
  onImplement: (proposal: DetectionAiProposal) => void;
}) {
  const { title, lines } = proposalText(item.proposal, labels);
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 rounded-field border border-border p-3">
      <div className="min-w-0 flex-1 space-y-1">
        <p className="font-medium break-words">{title}</p>
        {lines.map((line, index) => (
          <p key={index} className="break-words text-muted-foreground">
            {line}
          </p>
        ))}
        <p className="text-xs text-muted-foreground">{item.proposal.rationale}</p>
      </div>
      {canApply && (
        <Button size="sm" onClick={() => onImplement(item.proposal)}>
          Implementar
        </Button>
      )}
    </li>
  );
}
