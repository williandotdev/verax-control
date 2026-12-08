import { describe, expect, it } from 'vitest';
import {
  addBusinessHours,
  businessMsBetween,
  easterSunday,
  isBusinessDay,
  nationalHolidays,
} from './business-hours.js';

const HOUR = 3_600_000;
/** Um instante pelo relógio de Brasília (UTC-3). */
const brt = (local: string): Date => new Date(`${local}-03:00`);

describe('calendário de horas úteis', () => {
  it('acha a Páscoa e a Sexta-feira Santa', () => {
    expect(easterSunday(2024)).toBe('2024-03-31');
    expect(easterSunday(2026)).toBe('2026-04-05');
    expect(easterSunday(2027)).toBe('2027-03-28');
    expect(nationalHolidays(2026).has('2026-04-03')).toBe(true);
    expect(nationalHolidays(2027).has('2027-03-26')).toBe(true);
  });

  it('tem os feriados nacionais fixos, com o 20 de novembro', () => {
    const holidays = nationalHolidays(2026);
    for (const day of ['01-01', '04-21', '05-01', '09-07', '10-12', '11-02', '11-15', '11-20', '12-25']) {
      expect(holidays.has(`2026-${day}`)).toBe(true);
    }
    expect(holidays.size).toBe(10);
  });

  it('dia útil: de segunda a sexta, fora dos feriados; carnaval e Corpus Christi contam', () => {
    expect(isBusinessDay('2026-12-07')).toBe(true); // segunda
    expect(isBusinessDay('2026-12-05')).toBe(false); // sábado
    expect(isBusinessDay('2026-12-06')).toBe(false); // domingo
    expect(isBusinessDay('2026-12-25')).toBe(false); // Natal, sexta
    expect(isBusinessDay('2026-02-17')).toBe(true); // terça de carnaval
    expect(isBusinessDay('2026-06-04')).toBe(true); // Corpus Christi
  });

  it('soma horas dentro do expediente', () => {
    expect(addBusinessHours(brt('2026-12-07T10:00:00'), 4)).toEqual(brt('2026-12-07T14:00:00'));
    expect(addBusinessHours(brt('2026-12-07T14:00:00'), 4)).toEqual(brt('2026-12-07T18:00:00'));
  });

  it('passa para o dia útil seguinte o que não cabe no dia', () => {
    expect(addBusinessHours(brt('2026-12-07T16:00:00'), 4)).toEqual(brt('2026-12-08T11:00:00'));
    expect(addBusinessHours(brt('2026-12-07T18:00:00'), 4)).toEqual(brt('2026-12-08T13:00:00'));
    expect(addBusinessHours(brt('2026-12-07T23:30:00'), 4)).toEqual(brt('2026-12-08T13:00:00'));
  });

  it('antes das 9h, conta da abertura', () => {
    expect(addBusinessHours(brt('2026-12-07T07:00:00'), 4)).toEqual(brt('2026-12-07T13:00:00'));
  });

  it('pula o fim de semana e os feriados', () => {
    // Sexta às 17h: 1 h na sexta, 3 h na segunda.
    expect(addBusinessHours(brt('2026-12-04T17:00:00'), 4)).toEqual(brt('2026-12-07T12:00:00'));
    // Sábado: a segunda às 13h.
    expect(addBusinessHours(brt('2026-12-05T10:00:00'), 4)).toEqual(brt('2026-12-07T13:00:00'));
    // Quinta, 24/12, às 16h: 2 h na quinta; Natal na sexta; o resto na segunda, 28/12.
    expect(addBusinessHours(brt('2026-12-24T16:00:00'), 4)).toEqual(brt('2026-12-28T11:00:00'));
    // Quinta antes da Sexta-feira Santa de 2026.
    expect(addBusinessHours(brt('2026-04-02T17:00:00'), 4)).toEqual(brt('2026-04-06T12:00:00'));
  });

  it('o instante é o mesmo em qualquer fuso de quem chama (UTC-3 fixo)', () => {
    expect(addBusinessHours(new Date('2026-12-07T13:00:00Z'), 4).toISOString()).toBe(
      '2026-12-07T17:00:00.000Z',
    );
  });

  it('recusa horas negativas e devolve o próprio instante com zero', () => {
    expect(() => addBusinessHours(brt('2026-12-07T10:00:00'), -1)).toThrow(RangeError);
    expect(addBusinessHours(brt('2026-12-05T10:00:00'), 0)).toEqual(brt('2026-12-05T10:00:00'));
  });

  it('mede o tempo útil entre dois instantes', () => {
    expect(businessMsBetween(brt('2026-12-04T17:00:00'), brt('2026-12-07T10:00:00'))).toBe(2 * HOUR);
    expect(businessMsBetween(brt('2026-12-05T08:00:00'), brt('2026-12-06T20:00:00'))).toBe(0);
    expect(businessMsBetween(brt('2026-12-07T10:00:00'), brt('2026-12-07T09:00:00'))).toBe(0);
    expect(businessMsBetween(brt('2026-12-07T08:00:00'), brt('2026-12-08T20:00:00'))).toBe(18 * HOUR);
  });

  it('somar e medir concordam em qualquer começo', () => {
    const start = brt('2026-12-01T00:00:00').getTime();
    for (let step = 0; step < 24 * 14; step += 1) {
      const from = new Date(start + step * HOUR + 17 * 60_000);
      const due = addBusinessHours(from, 4);
      expect(businessMsBetween(from, due)).toBe(4 * HOUR);
    }
  });
});
