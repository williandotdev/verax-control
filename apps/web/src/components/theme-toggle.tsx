import { Monitor, Moon, Sun } from 'lucide-react';
import { type ThemePreference, useTheme } from '@/design/theme';
import { cn } from '@/lib/cn';

const OPTIONS: { value: ThemePreference; label: string; icon: typeof Sun }[] = [
  { value: 'light', label: 'Claro', icon: Sun },
  { value: 'dark', label: 'Escuro', icon: Moon },
  { value: 'system', label: 'Sistema', icon: Monitor },
];

/** Escolha de tema: claro, escuro ou o do sistema operacional. */
export function ThemeToggle() {
  const [preference, setPreference] = useTheme();
  return (
    <div
      data-tour="tema"
      role="radiogroup"
      aria-label="Tema"
      className="inline-flex rounded-full border border-border bg-surface-raised/60 p-0.5"
    >
      {OPTIONS.map(({ value, label, icon: Icon }) => (
        <button
          key={value}
          type="button"
          role="radio"
          aria-checked={preference === value}
          aria-label={label}
          title={label}
          onClick={() => setPreference(value)}
          className={cn(
            'inline-flex size-7 items-center justify-center rounded-full text-muted-foreground hover:text-foreground',
            preference === value && 'bg-primary text-primary-foreground hover:text-primary-foreground',
          )}
        >
          <Icon aria-hidden className="size-4" />
        </button>
      ))}
    </div>
  );
}
