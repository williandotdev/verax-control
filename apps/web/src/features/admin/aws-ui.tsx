import { ExternalLink } from 'lucide-react';
import type { ReactNode } from 'react';
import { TableFrame } from '@/components/data-table';
import { cn } from '@/lib/cn';

/**
 * As peças visuais da seção da AWS. O ícone do tom, o selo, o aviso e a etiqueta são as peças únicas do painel
 * (`components/ui/status.tsx`, E-12), reexportadas aqui para as telas da AWS.
 */
export { Notice, Tag, ToneBadge, ToneIcon } from '@/components/ui/status';

/** Uma seção da tela da conta, com o título ligado a ela (região nomeada para o leitor de tela). */
export function Section({
  id,
  title,
  children,
  className,
}: {
  id: string;
  title: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      id={id}
      aria-labelledby={`${id}-titulo`}
      className={cn('space-y-3 rounded-field border p-3', className)}
    >
      <h3 id={`${id}-titulo`} className="text-sm font-semibold">
        {title}
      </h3>
      {children}
    </section>
  );
}

/**
 * Uma tabela dentro do quadro de tabela do painel (`TableFrame`): altura que encaixa na janela, rolagem por dentro nos
 * dois sentidos (de lado no celular, ou com um texto mais largo) e cabeçalho fixo. Toda tabela desta seção passa por
 * aqui, para nenhuma ficar sem o que o quadro precisa: ele é uma região com o nome da tabela e recebe o foco do
 * teclado, com o contorno de foco à vista. Sem mouse, é o foco no quadro que deixa rolar até as colunas da direita
 * (uma tabela só de texto não tem outro ponto de foco). Sem paginação: as conferências da conexão apontam para a linha
 * de uma fonte (`#aws-fonte-…`), e a linha apontada precisa estar na tela; o salto rola o quadro até ela.
 */
export function ScrollTable({
  caption,
  className,
  tableClassName,
  children,
}: {
  /** O nome da tabela, um para cada tabela da tela: a legenda dela e, com "Tabela: " na frente, o nome do quadro. */
  caption: string;
  className?: string;
  tableClassName?: string;
  /** O cabeçalho e o corpo da tabela (`thead` e `tbody`). */
  children: ReactNode;
}) {
  return (
    <TableFrame label={`Tabela: ${caption}`} className={cn('rounded-field border', className)}>
      <table className={cn('w-full', tableClassName)}>
        <caption className="sr-only">{caption}</caption>
        {children}
      </table>
    </TableFrame>
  );
}

/** Link para fora do painel, em outra aba, sem dar à página aberta acesso a esta. */
export function OutLink({
  href,
  children,
  className,
}: {
  href: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={cn('inline-flex items-center gap-1 underline', className)}
    >
      {children}
      <ExternalLink aria-hidden className="size-3.5" />
    </a>
  );
}

/** Um termo do console da AWS em inglês, entre parênteses depois do nome em português. */
export function ConsoleTerm({ pt, en }: { pt: string; en: string }) {
  return (
    <>
      <strong className="font-semibold">{pt}</strong> (<span lang="en">{en}</span>)
    </>
  );
}
