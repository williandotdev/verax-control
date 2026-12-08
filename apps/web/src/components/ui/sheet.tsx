import { X } from 'lucide-react';
import { Dialog } from 'radix-ui';
import { type ReactNode, useRef } from 'react';
import { cn } from '@/lib/cn';
import { Button } from './button';

/**
 * Painel lateral para o detalhe de um item da lista. É um diálogo acessível: o foco fica preso no painel, Esc ou o
 * botão fecham, e o foco volta para quem abriu. O painel abre pela URL (sem gatilho do Radix), então ele mesmo guarda
 * o elemento em foco ao abrir e o devolve ao fechar.
 *
 * O fundo escuro é uma `div` comum, e não o `Dialog.Overlay`: a trava de rolagem do overlay injeta um `<style>` na
 * página, que a CSP de produção (`style-src 'self'`) recusa. A trava fica numa regra do `index.css` (`data-sheet`);
 * o foco preso, o Esc e o `aria-hidden` no resto da página continuam com o `Dialog.Content`.
 */
export function Sheet({
  open,
  onOpenChange,
  title,
  description,
  size = 'default',
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  /** `wide`: para o detalhe com tabela (a conta AWS e as fontes dela). No celular, os dois ocupam a tela inteira. */
  size?: 'default' | 'wide';
  children: ReactNode;
}) {
  const opener = useRef<HTMLElement | null>(null);
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <div aria-hidden className="overlay pointer-events-auto fixed inset-0 z-40" />
        <Dialog.Content
          data-sheet=""
          {...(description ? {} : { 'aria-describedby': undefined })}
          onOpenAutoFocus={() => {
            opener.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
          }}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            if (opener.current?.isConnected) opener.current.focus();
            opener.current = null;
          }}
          className={cn(
            'fixed inset-y-0 right-0 z-50 flex w-full flex-col border-l bg-surface shadow-float focus:outline-none',
            'md:inset-y-3 md:right-3 md:w-[calc(100%-1.5rem)] md:rounded-panel md:border',
            size === 'wide' ? 'max-w-4xl' : 'max-w-xl',
          )}
        >
          <header className="flex items-start justify-between gap-3 border-b px-6 py-5">
            <div className="min-w-0 space-y-1">
              <Dialog.Title className="text-lg font-semibold tracking-tight">{title}</Dialog.Title>
              {description && (
                <Dialog.Description className="text-sm text-muted-foreground">
                  {description}
                </Dialog.Description>
              )}
            </div>
            <Dialog.Close asChild>
              <Button variant="ghost" size="icon" aria-label="Fechar">
                <X aria-hidden />
              </Button>
            </Dialog.Close>
          </header>
          <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
