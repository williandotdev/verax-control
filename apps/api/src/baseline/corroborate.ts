import type { SeveritySignalCode } from '@verax/shared';
import type { SeveritySignal } from '../alerts/severity-adjust.js';

/**
 * Os sinais do histórico do cliente ("novo para este cliente" e o volume acima do normal) sozinhos só informam (decisão de
 * 03/12/2026): o motivo fica visível, mas não muda a severidade nem dispara e-mail. Combinados com outro sinal de ataque
 * que eleva (login depois de falhas, requisição que passou pelo WAF, IP em lista de bloqueio ou saída do Tor...), eles
 * confirmam o ataque e elevam como sinal forte: o alerta sobe um degrau e pode chegar a crítico.
 */
export const HISTORY_SIGNALS: ReadonlySet<SeveritySignalCode> = new Set<SeveritySignalCode>([
  'first_seen_country',
  'first_seen_asn',
  'first_seen_user',
  'first_seen_agent',
  'volume_above_baseline',
]);

/** Os sinais com o histórico decidido pelo resto: informação sozinho, elevação forte quando há outro sinal de ataque. */
export function corroborate(signals: readonly SeveritySignal[]): SeveritySignal[] {
  const attack = signals.some((signal) => !HISTORY_SIGNALS.has(signal.code) && signal.direction === 'up');
  return signals.map((signal) => {
    if (!HISTORY_SIGNALS.has(signal.code)) return signal;
    return attack
      ? { ...signal, direction: 'up', strength: 'strong' }
      : { ...signal, direction: 'info', strength: 'weak' };
  });
}
