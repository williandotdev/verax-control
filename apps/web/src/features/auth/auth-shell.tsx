import type { ReactNode } from 'react';
import { BrandLockup } from '@/components/brand/logo';
import { ThemeToggle } from '@/components/theme-toggle';

/**
 * Moldura das telas de autenticação: o fundo claro e suave do painel, a logo, o cartão de vidro central e o tema. Tudo
 * segue o tema escolhido.
 */
export function AuthShell({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-8 p-6">
      <BrandLockup size="lg" />
      <div className="glass w-full max-w-sm space-y-6 rounded-panel p-7">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="text-sm text-muted-foreground">{description}</p>}
        </div>
        {children}
      </div>
      <ThemeToggle />
    </div>
  );
}

export function FormError({ message }: { message: string | undefined }) {
  if (!message) return null;
  return (
    <p role="alert" className="rounded-field border border-critical/40 bg-critical/5 px-3 py-2 text-sm">
      {message}
    </p>
  );
}

export function FormNotice({ message }: { message: string | undefined }) {
  if (!message) return null;
  return (
    <p role="status" className="rounded-field border border-ok/50 bg-ok/10 px-3 py-2 text-sm">
      {message}
    </p>
  );
}
