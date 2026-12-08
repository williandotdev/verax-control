import { GUIDANCE_PERMISSION } from '@verax/shared';
import { ArrowLeft, ChevronLeft, ChevronRight, X } from 'lucide-react';
import { Dialog } from 'radix-ui';
import { type ReactNode, useEffect, useRef } from 'react';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { CaseDetailView } from '@/features/cases/case-detail';
import { useCase } from '@/features/cases/cases-api';
import { alertCount, QUEUE_LABELS } from '@/features/cases/labels';
import { FindingDetailView } from '@/features/findings/finding-detail';
import { useFinding } from '@/features/findings/findings-api';
import { FINDING_SOURCE_LABELS, findingOriginLabel } from '@/features/findings/labels';
import { IncidentDetailView } from '@/features/incidents/incident-detail';
import { useIncident } from '@/features/incidents/incidents-api';
import { incidentTitle } from '@/features/incidents/narrative';
import { useMe } from '@/features/session/session';
import { cn } from '@/lib/cn';
import { plural } from '@/lib/format';
import type { DetailNeighbors, DetectionItem } from './detail-neighbors';
import type { DetectionSelection } from './url-state';

interface DetailContent {
  title: ReactNode;
  description?: ReactNode;
  body: ReactNode;
}

function useIncidentContent(id: string | null): DetailContent {
  const { data: me } = useMe();
  const incident = useIncident(id ?? '', id !== null);
  if (incident.isError) {
    return {
      title: 'Incidente',
      body: <ErrorState error={incident.error} onRetry={() => void incident.refetch()} />,
    };
  }
  if (!incident.data)
    return { title: 'Incidente', body: <LoadingState rows={6} label="Carregando o incidente" /> };
  return {
    title: incidentTitle(incident.data),
    description: `Incidente · ${plural(incident.data.findingCount, 'alerta', 'alertas')}`,
    body: (
      <IncidentDetailView
        key={incident.data.id}
        incident={incident.data}
        canWrite={me?.permissions.includes('incidents:write') === true}
        canGuide={me?.permissions.includes(GUIDANCE_PERMISSION) === true}
      />
    ),
  };
}

function useFindingContent(id: string | null): DetailContent {
  const finding = useFinding(id);
  if (finding.isError) {
    return {
      title: 'Alerta',
      body: <ErrorState error={finding.error} onRetry={() => void finding.refetch()} />,
    };
  }
  if (!finding.data) return { title: 'Alerta', body: <LoadingState rows={6} label="Carregando o alerta" /> };
  return {
    title: finding.data.title,
    description: `${FINDING_SOURCE_LABELS[finding.data.source]} · ${findingOriginLabel(finding.data.accountId)}`,
    body: <FindingDetailView key={finding.data.id} finding={finding.data} />,
  };
}

function useCaseContent(id: string | null): DetailContent {
  const detail = useCase(id);
  if (detail.isError) {
    return {
      title: 'Caso',
      body: <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />,
    };
  }
  if (!detail.data) return { title: 'Caso', body: <LoadingState rows={6} label="Carregando o caso" /> };
  return {
    title: detail.data.title,
    description: `Caso · ${QUEUE_LABELS[detail.data.queue]} · ${alertCount(detail.data.counts.total)}`,
    body: <CaseDetailView key={detail.data.id} detail={detail.data} />,
  };
}

/** Os nomes dos botões de passar ao vizinho, pelo tipo do item aberto (o texto visível, "Anterior" e "Próximo", vai junto). */
const STEP_LABELS: Readonly<Record<DetectionItem['kind'], { previous: string; next: string; item: string }>> =
  {
    finding: { previous: 'Alerta anterior', next: 'Próximo alerta', item: 'Alerta' },
    case: { previous: 'Caso anterior', next: 'Próximo caso', item: 'Caso' },
    incident: { previous: 'Incidente anterior', next: 'Próximo incidente', item: 'Incidente' },
  };

/** O que recebe o foco: um elemento da página ou um ponto do radar (um `<g>` do SVG, com `tabindex`). */
type Focusable = HTMLElement | SVGElement;

/** Para onde o foco vai quando quem abriu o detalhe não existe mais: a lista. */
function listRegion(): HTMLElement | null {
  return document.querySelector<HTMLElement>('main [data-tour="deteccoes-lista"]');
}

/**
 * O detalhe do item escolhido (pedido do responsável de 04/12/2026): o caso (o que os alertas têm em comum, o que foge do
 * padrão, os alertas), o incidente (resumo, primeiro passo, tratamento, linha do tempo, ativos e MITRE) ou o alerta (campos,
 * decisão, triagem, Bloquear IP, exceção, comentários e o evento bruto), numa janela modal grande por cima da tela. O radar, a
 * situação e a lista ficam onde estão, por trás; no celular, a janela ocupa a tela inteira.
 *
 * É o diálogo acessível de sempre: o foco vai para o título ao abrir e fica preso na janela; Esc ou o X fecham, e o foco volta
 * para quem abriu (`returnFocus`, ou o que tinha o foco ao abrir; sem nenhum dos dois, a lista). Um clique no fundo não fecha:
 * o comentário, o porquê da decisão e o motivo da exceção ficam só na tela até serem enviados, e um clique fora (para tirar o
 * foco da caixa de texto, ou por engano) os perderia. A janela abre pela URL (`?alerta=`, `?caso=`, `?incidente=`), sem
 * gatilho do Radix. Com o item na página da lista que está na tela, "Anterior" e "Próximo" passam ao vizinho sem fechar.
 *
 * O fundo escuro é uma `div` comum, e não o `Dialog.Overlay`: a trava de rolagem do overlay injeta um `<style>` na página, que a
 * CSP de produção (`style-src 'self'`) recusa. A trava fica numa regra do `index.css` (`data-sheet`), como na `Sheet`.
 */
export function DetectionDetailModal({
  selection,
  onClose,
  onBack,
  neighbors,
  onStep,
  returnFocus,
}: {
  selection: DetectionSelection;
  onClose: () => void;
  /** O item foi aberto de dentro de um caso: o botão que volta a ele. */
  onBack?: (() => void) | undefined;
  /** Os vizinhos do item na lista da tela; sem eles, a janela não tem "Anterior" nem "Próximo". */
  neighbors?: DetailNeighbors | undefined;
  onStep?: ((item: DetectionItem) => void) | undefined;
  /** Quem recebe o foco ao fechar, quando a tela sabe melhor do que "quem tinha o foco ao abrir". */
  returnFocus?: (() => Focusable | null) | undefined;
}) {
  const incident = useIncidentContent(selection?.kind === 'incident' ? selection.id : null);
  const finding = useFindingContent(selection?.kind === 'finding' ? selection.id : null);
  const openCase = useCaseContent(selection?.kind === 'case' ? selection.id : null);
  const content = { incident, finding, case: openCase }[selection?.kind ?? 'finding'];
  const opener = useRef<Focusable | null>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const container = useRef<HTMLDivElement>(null);

  // Outro item na mesma janela (um link do detalhe, "Voltar ao caso"): o que tinha o foco saiu da tela, e ele volta ao
  // título. "Anterior" e "Próximo" continuam na tela, com o foco, para passar de novo.
  const key = selection ? `${selection.kind}:${selection.id}` : null;
  useEffect(() => {
    if (key === null) return;
    const active = document.activeElement;
    if (active === null || active === document.body || active === container.current || !active.isConnected) {
      title.current?.focus();
    }
  }, [key]);

  const back = onBack && (
    <Button variant="ghost" size="sm" className="-ml-3 max-md:h-11" onClick={onBack}>
      <ArrowLeft aria-hidden />
      Voltar ao caso
    </Button>
  );
  const labels = STEP_LABELS[selection?.kind ?? 'finding'];

  return (
    <Dialog.Root
      open={selection !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <div aria-hidden className="pointer-events-auto fixed inset-0 z-40 bg-foreground/30" />
        <Dialog.Content
          ref={container}
          data-sheet=""
          data-detection-detail=""
          {...(content.description ? {} : { 'aria-describedby': undefined })}
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            const active = document.activeElement;
            opener.current =
              (active instanceof HTMLElement || active instanceof SVGElement) && active !== document.body
                ? active
                : null;
            title.current?.focus();
          }}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            const target = [returnFocus?.() ?? null, opener.current, listRegion()].find(
              (element) => element?.isConnected,
            );
            opener.current = null;
            target?.focus();
          }}
          // Um clique no fundo não fecha (e não perde o texto ainda não enviado): só Esc ou o X.
          onPointerDownOutside={(event) => event.preventDefault()}
          className={cn(
            'fixed z-50 flex flex-col bg-surface shadow-lg focus:outline-none',
            // No celular, a tela inteira; do tablet para cima, uma janela grande no centro, da mesma altura em todo item.
            'max-md:inset-0 max-md:h-dvh max-md:w-full',
            'md:top-1/2 md:left-1/2 md:h-[calc(100dvh-4rem)] md:max-h-240 md:w-[calc(100vw-4rem)] md:max-w-4xl md:-translate-x-1/2 md:-translate-y-1/2 md:rounded-xl md:border',
          )}
        >
          <header className="flex items-start justify-between gap-3 border-b px-4 py-3 md:px-6 md:py-4">
            <div className="min-w-0 space-y-1">
              {back}
              <Dialog.Title
                ref={title}
                tabIndex={-1}
                className="text-lg font-semibold wrap-anywhere focus:outline-none"
              >
                {content.title}
              </Dialog.Title>
              {content.description && (
                <Dialog.Description className="text-sm text-muted-foreground">
                  {content.description}
                </Dialog.Description>
              )}
            </div>
            <Dialog.Close asChild>
              <Button variant="ghost" size="icon" className="max-md:size-11" aria-label="Fechar o detalhe">
                <X aria-hidden />
              </Button>
            </Dialog.Close>
          </header>
          <div className="min-h-0 flex-1 space-y-6 overflow-y-auto px-4 py-4 md:px-6">{content.body}</div>
          {neighbors && onStep && (
            <footer className="flex items-center justify-between gap-2 border-t px-4 py-2 md:px-6">
              <Button
                variant="ghost"
                size="sm"
                className="max-md:h-11"
                aria-label={labels.previous}
                disabled={neighbors.previous === null}
                onClick={() => neighbors.previous && onStep(neighbors.previous)}
              >
                <ChevronLeft aria-hidden />
                Anterior
              </Button>
              <p aria-live="polite" className="text-sm text-muted-foreground tabular-nums">
                {neighbors.index === null ? (
                  // Decidido, o item saiu da lista relida: "Próximo" leva ao que ocupou o lugar dele.
                  <>
                    <span className="sr-only">{labels.item}: </span>
                    Fora da lista
                    <span className="sr-only"> com os filtros de agora</span>
                  </>
                ) : (
                  <>
                    <span className="sr-only">{labels.item} </span>
                    {neighbors.index + 1} de {neighbors.total}
                    <span className="sr-only"> nesta página da lista</span>
                  </>
                )}
              </p>
              <Button
                variant="ghost"
                size="sm"
                className="max-md:h-11"
                aria-label={labels.next}
                disabled={neighbors.next === null}
                onClick={() => neighbors.next && onStep(neighbors.next)}
              >
                Próximo
                <ChevronRight aria-hidden />
              </Button>
            </footer>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
