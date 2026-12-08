import type { ReactNode } from 'react';
import { ThemeToggle } from '@/components/theme-toggle';

/** A moldura da tela de acesso (`/entrar`): a barra de vidro com o nome do console e o cartão no centro, sem o menu. */
export function AuthFrame({
  title,
  description,
  children,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="min-h-screen">
      <header className="mx-auto max-w-6xl px-3 pt-3">
        <div className="glass flex flex-wrap items-center justify-between gap-3 rounded-panel px-5 py-3">
          <div>
            <p className="text-xs font-medium tracking-[0.08em] text-muted-foreground uppercase">
              Verax Control
            </p>
            <p className="text-lg font-semibold tracking-tight">Console do responsável</p>
          </div>
          <ThemeToggle />
        </div>
      </header>
      <main id="conteudo" className="mx-auto max-w-md px-4 py-10">
        <div className="glass space-y-5 rounded-panel p-7">
          <div className="space-y-1">
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            {description !== undefined && <p className="text-sm text-muted-foreground">{description}</p>}
          </div>
          {children}
        </div>
      </main>
    </div>
  );
}
