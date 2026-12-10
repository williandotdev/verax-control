import { Shuffle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { FieldShell, INPUT } from '@/form/fields';
import { useField } from '@/form/form-context';
import { cn } from '@/lib/cn';

/**
 * O subdomínio público no cadastro: o endereço do painel e da API, separado do slug. O "Gerar" pede ao cp-admin um
 * sorteio livre agora (8 caracteres, sem o nome do cliente); quem chama grava no rascunho. Recusado no envio (outro
 * cadastro tomou o nome no meio), o erro aparece no campo e o "Gerar" sorteia outro. Vazio, o endereço é o slug.
 */
export function PublicSubdomainField({
  onGenerate,
  generating,
  failure,
}: {
  onGenerate: () => void;
  generating: boolean;
  /** O sorteio que falhou (a API fora do ar, nenhum livre), para tentar de novo. */
  failure?: string;
}) {
  const binding = useField(['publicSubdomain']);
  return (
    <FieldShell
      binding={binding}
      label="Subdomínio público"
      hint="O endereço do painel e da API, sem o nome do cliente: use Gerar. Vazio, o endereço é o slug."
      {...(failure === undefined ? {} : { localError: failure })}
    >
      {(describedBy, invalid) => (
        <div className="flex gap-2">
          <input
            id={binding.id}
            className={cn(INPUT, 'font-mono')}
            type="text"
            autoComplete="off"
            spellCheck={false}
            value={typeof binding.value === 'string' ? binding.value : ''}
            disabled={binding.readOnly}
            aria-invalid={invalid || undefined}
            aria-describedby={describedBy}
            onChange={(event) => binding.set(event.target.value === '' ? undefined : event.target.value)}
          />
          <Button
            type="button"
            variant="secondary"
            onClick={onGenerate}
            disabled={binding.readOnly || generating}
          >
            <Shuffle aria-hidden />
            {generating ? 'Gerando…' : 'Gerar'}
          </Button>
        </div>
      )}
    </FieldShell>
  );
}
