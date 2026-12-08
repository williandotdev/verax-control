import { cn } from '@/lib/cn';

/**
 * Anel de progresso de traço fino (a linha "vidro" de 07/12/2026): o trilho num tom leve da tinta e o arco na tinta
 * neutra, nunca na cor da severidade. É só desenho (`aria-hidden`): o valor vem sempre escrito ao lado, em texto.
 */
export function ProgressRing({
  value,
  size = 28,
  stroke = 3,
  className,
}: {
  /** De 0 a 100. */
  value: number;
  size?: number;
  stroke?: number;
  className?: string;
}) {
  const clamped = Math.min(100, Math.max(0, value));
  const radius = (size - stroke) / 2;
  const length = 2 * Math.PI * radius;
  return (
    <svg
      aria-hidden
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      className={cn('shrink-0 -rotate-90', className)}
    >
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        strokeWidth={stroke}
        className="stroke-foreground/15"
      />
      {clamped > 0 && (
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${(length * clamped) / 100} ${length}`}
          className="stroke-foreground"
        />
      )}
    </svg>
  );
}
