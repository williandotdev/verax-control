import { Fragment, type ReactNode } from 'react';
import { SEVERITY_STYLES } from '@/design/severity';

/** Uma página do PDF: o rótulo numerado, o título, o subtítulo e o corpo (`executive-document.css`). */
export interface DocumentPage {
  key: string;
  tone: 'light' | 'dark';
  label: string;
  title: string;
  subtitle?: string;
  body: ReactNode;
}

/** `compact`: cartões mais baixos e número menor, para a página que leva também uma tabela. */
export function Cards({
  children,
  columns,
  compact = false,
}: {
  children: ReactNode;
  columns: number;
  compact?: boolean;
}) {
  return (
    <div className={`exec-cards exec-cards--${columns}${compact ? ' exec-cards--compact' : ''}`}>
      {children}
    </div>
  );
}

export function NumberCard({ label, value, caption }: { label: string; value: ReactNode; caption: string }) {
  return (
    <div className="exec-card">
      <p className="exec-card-label">{label}</p>
      <p className="exec-number">{value}</p>
      <p className="exec-caption">{caption}</p>
    </div>
  );
}

/** Um gráfico do PDF num cartão: o título em mono, a legenda (com mais de uma série) e o desenho. */
export function ChartCard({
  title,
  legend,
  children,
}: {
  title: string;
  legend?: readonly { tone: string; label: string }[];
  children: ReactNode;
}) {
  return (
    <div className="exec-card exec-chart-card">
      <div className="exec-chart-head">
        <p className="exec-strip-title">{title}</p>
        {legend && legend.length > 1 && (
          <ul className="exec-legend">
            {legend.map((item) => (
              <li key={item.label}>
                <span className={`exec-swatch exec-swatch--${item.tone}`} />
                {item.label}
              </li>
            ))}
          </ul>
        )}
      </div>
      {children}
    </div>
  );
}

export function SeverityCell({ severity }: { severity: keyof typeof SEVERITY_STYLES }) {
  const { icon: Icon, label } = SEVERITY_STYLES[severity];
  return (
    <span className="exec-cell">
      <Icon aria-hidden className={`exec-icon exec-sev--${severity}`} />
      {label}
    </span>
  );
}

/** Só algarismos (sem expressão regular: a varredura de SAST não aceita regex sobre texto de fora). */
function isNumber(part: string): boolean {
  return part !== '' && [...part].every((char) => char >= '0' && char <= '9');
}

/** Uma duração ("1 h 30 min") com as unidades menores, para caber no cartão. */
export function DurationValue({ text }: { text: string }) {
  const parts = text.split(' ');
  if (!parts.some(isNumber)) return text;
  return (
    <>
      {parts.map((part, index) =>
        isNumber(part) ? (
          <Fragment key={index}>
            {index > 0 ? ' ' : ''}
            {part}
          </Fragment>
        ) : (
          <small key={index}> {part}</small>
        ),
      )}
    </>
  );
}
