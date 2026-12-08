import { guidanceStatusOf, type IncidentGuidance } from '@verax/shared';
import { useEffect, useState } from 'react';

/** O texto e o relógio do prazo de orientação (08/12/2026), fora dos componentes (`guidance.tsx`). */

const MINUTE = 60_000;

/** Um tempo útil curto: "40 min", "2 h", "2 h 10 min" (horas úteis passam de 24 sem virar dias). */
export function formatBusinessDuration(ms: number): string {
  const minutes = Math.max(0, Math.round(ms / MINUTE));
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest === 0 ? `${hours} h` : `${hours} h ${rest} min`;
}

/** O relógio da tela, de minuto em minuto: o tempo que falta anda sem esperar nova leitura da API. */
export function useMinuteClock(): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), MINUTE);
    return () => window.clearInterval(timer);
  }, []);
  return now;
}

/** O texto curto do estado: o selo da lista e a linha do detalhe. */
export function guidanceLabel(guidance: IncidentGuidance, now: Date): string {
  const status = guidanceStatusOf(guidance, now);
  const amount = formatBusinessDuration(status.businessMs);
  switch (status.state) {
    case 'pending':
    case 'due_soon':
      return `Orientação: faltam ${amount} úteis`;
    case 'overdue':
      return `Orientação atrasada ${amount} úteis`;
    case 'met':
      return `Orientação cumprida em ${formatBusinessDuration(status.tookBusinessMs ?? 0)} úteis`;
    case 'late':
      return `Orientação com ${amount} úteis de atraso`;
  }
}
