import { describe, expect, it } from 'vitest';
import type { SeveritySignal } from '../alerts/severity-adjust.js';
import { adjustSeverity } from '../alerts/severity-adjust.js';
import { corroborate } from './corroborate.js';

const novelty: SeveritySignal = {
  code: 'first_seen_country',
  direction: 'up',
  strength: 'weak',
  text: 'Primeiro login no console deste cliente vindo deste país (PT).',
};
const volume: SeveritySignal = {
  code: 'volume_above_baseline',
  direction: 'up',
  strength: 'weak',
  text: 'Volume acima do normal deste cliente.',
};
const attack: SeveritySignal = {
  code: 'login_after_failures',
  direction: 'up',
  strength: 'strong',
  text: 'Login no console depois de 5 falhas do mesmo IP na última hora.',
};
const contained: SeveritySignal = {
  code: 'waf_blocked',
  direction: 'down',
  strength: 'strong',
  text: 'barrou',
};

describe('corroborate', () => {
  it('sozinho, o histórico só informa: a severidade não muda', () => {
    const signals = corroborate([novelty, volume]);
    expect(signals.map((signal) => signal.direction)).toEqual(['info', 'info']);
    expect(adjustSeverity('medium', signals, { logSource: 'cloudtrail' }).severity).toBe('medium');
  });

  it('um sinal que rebaixa não confirma ataque', () => {
    expect(corroborate([contained, volume])[1]?.direction).toBe('info');
  });

  it('com outro sinal de ataque, o histórico confirma e eleva como forte (pode chegar a crítico)', () => {
    const signals = corroborate([attack, novelty]);
    expect(signals[1]).toMatchObject({ direction: 'up', strength: 'strong' });
    const weakAttack: SeveritySignal = { ...attack, code: 'ip_contained', strength: 'weak' };
    expect(
      adjustSeverity('high', corroborate([{ ...weakAttack, code: 'waf_counted' }, volume]), {
        logSource: 'waf',
      }).severity,
    ).toBe('critical');
  });

  it('decidir de novo dá o mesmo resultado', () => {
    const once = corroborate([novelty]);
    expect(corroborate(once)).toEqual(once);
    expect(corroborate([...once, attack])[0]).toMatchObject({ direction: 'up', strength: 'strong' });
  });
});
