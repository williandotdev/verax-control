import { Copy } from 'lucide-react';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';

/**
 * Um valor para copiar com um clique (o subdomínio público, o endereço do painel ou da API): o texto em fonte fixa e o
 * botão "Copiar". O `navigator.clipboard` só existe em contexto seguro (https); sem ele, o botão nem aparece e o texto
 * continua selecionável.
 */
export function CopyValue({ value, label, className }: { value: string; label: string; className?: string }) {
  const [copied, setCopied] = useState<'ok' | 'failed' | undefined>();
  const clipboard =
    typeof navigator === 'undefined' ? undefined : (navigator.clipboard as Clipboard | undefined);

  async function copy() {
    try {
      await clipboard?.writeText(value);
      setCopied('ok');
    } catch {
      setCopied('failed');
    }
  }

  return (
    <span className={cn('inline-flex flex-wrap items-center gap-1', className)}>
      <span className="font-mono text-xs break-all">{value}</span>
      {clipboard !== undefined && (
        <Button
          variant="ghost"
          size="sm"
          className="h-6 px-1.5"
          aria-label={`Copiar ${label}`}
          onClick={() => void copy()}
        >
          <Copy aria-hidden className="size-3.5" />
        </Button>
      )}
      <span role="status" className="text-xs text-muted-foreground">
        {copied === 'ok' && 'Copiado.'}
        {copied === 'failed' && 'Não deu para copiar.'}
      </span>
    </span>
  );
}
