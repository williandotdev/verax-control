import { describe, expect, it } from 'vitest';
import {
  contrast,
  DARK,
  LIGHT,
  luminance,
  MATTE,
  over,
  parseColor,
  type Rgb,
  solid,
  token,
} from './tokens.js';

/**
 * As contas de contraste do topo do `theme.css`, feitas com os valores de verdade do arquivo: o texto contra cada
 * superfície (o fundo, o vidro no pior caso, a superfície sólida e a elevada), a severidade, o degradê do fundo e o mapa
 * de origens.
 */

const THEMES = { claro: LIGHT, escuro: DARK, grafite: MATTE } as const;

/** As superfícies onde texto pode ficar, cada uma no pior caso. */
function surfaces(
  theme: Map<string, string>,
  backgroundName: '--background' | '--brand',
): Record<string, Rgb> {
  const background = solid(theme, backgroundName);
  return {
    fundo: background,
    vidro: over(theme, '--glass', background),
    superfície: solid(theme, '--surface'),
    elevada: solid(theme, '--surface-raised'),
  };
}

const backgroundOf = (name: keyof typeof THEMES) => (name === 'grafite' ? '--brand' : '--background');

describe('texto (WCAG 2.2 AA, 4,5:1)', () => {
  for (const [name, theme] of Object.entries(THEMES)) {
    it(`${name}: tinta, apoio, discreto e vermelho de texto sobre todas as superfícies`, () => {
      const places = surfaces(theme, backgroundOf(name as keyof typeof THEMES));
      for (const ink of ['--foreground', '--muted-foreground', '--subtle-foreground', '--critical-text']) {
        for (const [place, color] of Object.entries(places)) {
          expect(contrast(solid(theme, ink), color), `${ink} sobre ${place}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    });
  }

  it('o texto da ação principal sobre ela, e o foco contra o fundo (3:1)', () => {
    for (const theme of [LIGHT, DARK]) {
      expect(
        contrast(solid(theme, '--primary-foreground'), solid(theme, '--primary')),
      ).toBeGreaterThanOrEqual(4.5);
      expect(
        contrast(solid(theme, '--primary-foreground'), solid(theme, '--primary-hover')),
      ).toBeGreaterThanOrEqual(4.5);
      expect(contrast(solid(theme, '--ring'), solid(theme, '--background'))).toBeGreaterThanOrEqual(3);
      expect(contrast(solid(theme, '--ring'), solid(theme, '--surface'))).toBeGreaterThanOrEqual(3);
    }
  });
});

describe('severidade', () => {
  const levels = ['critical', 'high', 'medium', 'low', 'ok'] as const;
  for (const name of ['escuro', 'grafite'] as const) {
    it(`${name}: todas as severidades >= 3:1 sobre todas as superfícies`, () => {
      const theme = THEMES[name];
      for (const level of levels) {
        for (const [place, color] of Object.entries(surfaces(theme, backgroundOf(name)))) {
          expect(
            contrast(solid(theme, `--severity-${level}`), color),
            `${level} sobre ${place}`,
          ).toBeGreaterThanOrEqual(3);
        }
      }
    });
  }

  it('claro: crítico e baixo >= 3:1 em todas; alto, médio e ok com ícone e rótulo (documentado)', () => {
    for (const color of Object.values(surfaces(LIGHT, '--background'))) {
      expect(contrast(solid(LIGHT, '--severity-critical'), color)).toBeGreaterThanOrEqual(3);
      expect(contrast(solid(LIGHT, '--severity-low'), color)).toBeGreaterThanOrEqual(3);
    }
  });

  it('a ordem de claro e escuro entre crítico, alto e médio (mais grave, mais escuro)', () => {
    for (const theme of [LIGHT, DARK]) {
      const [critical, high, medium] = ['critical', 'high', 'medium'].map((level) =>
        luminance(solid(theme, `--severity-${level}`)),
      );
      expect(critical).toBeLessThan(high ?? 0);
      expect(high).toBeLessThan(medium ?? 0);
    }
  });
});

describe('fundo controlado', () => {
  const tones = (value: string) => [...value.matchAll(/#[0-9a-f]{6}|rgb\([^)]*\)/gi)].map(([match]) => match);

  it('claro: todo tom do degradê é mais claro que o --background (o pior caso é ele)', () => {
    const floor = luminance(solid(LIGHT, '--background'));
    for (const tone of tones(token(LIGHT, '--page-gradient'))) {
      expect(luminance(parseColor(tone).rgb), tone).toBeGreaterThanOrEqual(floor);
    }
  });

  it('escuro: todo tom do degradê é mais escuro que o --background', () => {
    const ceiling = luminance(solid(DARK, '--background'));
    for (const tone of tones(token(DARK, '--page-gradient'))) {
      expect(luminance(parseColor(tone).rgb), tone).toBeLessThanOrEqual(ceiling);
    }
  });
});

describe('mapa de origens', () => {
  for (const [name, theme] of [
    ['claro', LIGHT],
    ['escuro', DARK],
  ] as const) {
    it(`${name}: terra visível sobre o mar, e as marcas >= 3:1 sobre os dois`, () => {
      const ocean = solid(theme, '--map-ocean');
      const land = solid(theme, '--map-land');
      expect(contrast(land, ocean)).toBeGreaterThanOrEqual(1.3);
      expect(contrast(solid(theme, '--map-coast'), ocean)).toBeGreaterThan(contrast(land, ocean));
      for (const mark of ['--severity-critical', '--muted-foreground', '--ring']) {
        expect(contrast(solid(theme, mark), ocean), `${mark} no mar`).toBeGreaterThanOrEqual(3);
        expect(contrast(solid(theme, mark), land), `${mark} na terra`).toBeGreaterThanOrEqual(3);
      }
      expect(contrast(solid(theme, '--muted-foreground'), ocean)).toBeGreaterThanOrEqual(4.5);
    });
  }
});
