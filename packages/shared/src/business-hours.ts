/**
 * Calendário de horas úteis da Verax (prazo de orientação do incidente crítico, 08/12/2026). O repositório não define
 * "horas úteis" em contrato, termos nem DPA; a regra adotada é esta:
 *
 * - de segunda a sexta, das 9h às 18h (nove horas úteis por dia, sem pausa de almoço);
 * - no horário de Brasília (`America/Sao_Paulo`), que está em UTC-3 o ano todo desde 2019 (sem horário de verão), como o
 *   resto do produto (`usage-day.ts`);
 * - fora os feriados nacionais oficiais: 1º/1, Sexta-feira Santa, 21/4, 1º/5, 7/9, 12/10, 2/11, 15/11, 20/11 (Lei
 *   14.759/2023) e 25/12. Carnaval e Corpus Christi são ponto facultativo e contam como dia útil; feriado estadual e
 *   municipal também não entra.
 *
 * Tudo aqui é função pura, sem relógio: quem chama passa o instante.
 */

/** O deslocamento fixo de Brasília (UTC-3). */
const OFFSET_MS = 3 * 3_600_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

/** A janela do dia útil, em horas do relógio de Brasília. */
export const BUSINESS_DAY_START_HOUR = 9;
export const BUSINESS_DAY_END_HOUR = 18;

/** Os feriados de data fixa (`MM-DD`). */
const FIXED_HOLIDAYS = [
  '01-01',
  '04-21',
  '05-01',
  '09-07',
  '10-12',
  '11-02',
  '11-15',
  '11-20',
  '12-25',
] as const;

/** O domingo de Páscoa do ano (algoritmo de Meeus/Jones/Butcher, calendário gregoriano), como `AAAA-MM-DD`. */
export function easterSunday(year: number): string {
  const a = year % 19;
  const b = Math.floor(year / 100);
  const c = year % 100;
  const d = Math.floor(b / 4);
  const e = b % 4;
  const f = Math.floor((b + 8) / 25);
  const g = Math.floor((b - f + 1) / 3);
  const h = (19 * a + b - d - g + 15) % 30;
  const i = Math.floor(c / 4);
  const k = c % 4;
  const l = (32 + 2 * e + 2 * i - h - k) % 7;
  const m = Math.floor((a + 11 * h + 22 * l) / 451);
  const month = Math.floor((h + l - 7 * m + 114) / 31);
  const day = ((h + l - 7 * m + 114) % 31) + 1;
  return `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

const holidayCache = new Map<number, ReadonlySet<string>>();

/** Os feriados nacionais do ano (`AAAA-MM-DD`), com a Sexta-feira Santa (dois dias antes da Páscoa). */
export function nationalHolidays(year: number): ReadonlySet<string> {
  const cached = holidayCache.get(year);
  if (cached) return cached;
  const easter = Date.parse(`${easterSunday(year)}T00:00:00Z`);
  const goodFriday = new Date(easter - 2 * DAY_MS).toISOString().slice(0, 10);
  const holidays = new Set<string>([...FIXED_HOLIDAYS.map((day) => `${year}-${day}`), goodFriday]);
  holidayCache.set(year, holidays);
  return holidays;
}

/** O dia `AAAA-MM-DD` é útil: de segunda a sexta e fora dos feriados nacionais. */
export function isBusinessDay(day: string): boolean {
  const weekday = new Date(`${day}T00:00:00Z`).getUTCDay();
  if (weekday === 0 || weekday === 6) return false;
  return !nationalHolidays(Number(day.slice(0, 4))).has(day);
}

/** O instante no "relógio de Brasília" (ms em que os campos UTC leem a hora local). */
const toLocal = (at: number): number => at - OFFSET_MS;
const fromLocal = (local: number): number => local + OFFSET_MS;
const localDayStart = (local: number): number => Math.floor(local / DAY_MS) * DAY_MS;
const dayOf = (localStart: number): string => new Date(localStart).toISOString().slice(0, 10);

/** A janela útil do dia local que começa em `localStart` (vazia se o dia não é útil). */
function windowOf(localStart: number): { start: number; end: number } | null {
  if (!isBusinessDay(dayOf(localStart))) return null;
  return {
    start: localStart + BUSINESS_DAY_START_HOUR * HOUR_MS,
    end: localStart + BUSINESS_DAY_END_HOUR * HOUR_MS,
  };
}

/** Teto de dias percorridos (cerca de dois anos): nenhum prazo útil chega perto disso. */
const MAX_DAYS = 800;

/**
 * O instante em que se completam `hours` horas úteis a partir de `start`. Começar fora do expediente conta a partir da
 * abertura do próximo dia útil; o prazo que cai no fim exato do expediente fica às 18h.
 */
export function addBusinessHours(start: Date, hours: number): Date {
  if (!Number.isFinite(hours) || hours < 0) throw new RangeError('horas úteis inválidas');
  let remaining = Math.round(hours * HOUR_MS);
  let cursor = toLocal(start.getTime());
  if (remaining === 0) return new Date(start.getTime());
  for (let day = 0; day < MAX_DAYS; day += 1) {
    const dayStart = localDayStart(cursor);
    const window = windowOf(dayStart);
    if (window !== null && cursor < window.end) {
      const from = Math.max(cursor, window.start);
      const available = window.end - from;
      if (remaining <= available) return new Date(fromLocal(from + remaining));
      remaining -= available;
    }
    cursor = dayStart + DAY_MS;
  }
  throw new RangeError('prazo útil longo demais');
}

/**
 * O tempo útil (ms) entre dois instantes: só o que cai no expediente dos dias úteis. Zero quando `to` não é depois de
 * `from`.
 */
export function businessMsBetween(from: Date, to: Date): number {
  const end = toLocal(to.getTime());
  let cursor = toLocal(from.getTime());
  if (end <= cursor) return 0;
  let total = 0;
  for (let day = 0; day < MAX_DAYS && cursor < end; day += 1) {
    const dayStart = localDayStart(cursor);
    const window = windowOf(dayStart);
    if (window !== null) {
      const a = Math.max(cursor, window.start);
      const b = Math.min(end, window.end);
      if (b > a) total += b - a;
    }
    cursor = dayStart + DAY_MS;
  }
  return total;
}
