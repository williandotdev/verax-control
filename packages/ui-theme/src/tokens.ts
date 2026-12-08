import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/** O CSS da base visual, como ele é publicado para os apps. */
export const THEME_PATH = fileURLToPath(new URL('../theme.css', import.meta.url));
// eslint-disable-next-line security/detect-non-literal-fs-filename -- o arquivo fixo do pacote, ao lado desta pasta
export const THEME_CSS = readFileSync(THEME_PATH, 'utf8');

/** As declarações `--nome: valor;` de um bloco, sem os comentários. */
function declarations(block: string): Map<string, string> {
  const result = new Map<string, string>();
  const clean = block.replace(/\/\*[\s\S]*?\*\//g, '');
  for (const match of clean.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
    const [, name = '', value = ''] = match;
    result.set(name, value.trim().replace(/\s+/g, ' '));
  }
  return result;
}

/** O corpo do primeiro bloco cujo seletor é exatamente `selector` (no nível de cima do arquivo). */
function block(selector: string): string {
  const css = THEME_CSS.replace(/\/\*[\s\S]*?\*\//g, '');
  const start = css.indexOf(`\n${selector} {`);
  if (start < 0) throw new Error(`bloco ${selector} não encontrado`);
  const open = css.indexOf('{', start);
  const close = css.indexOf('\n}', open);
  return css.slice(open + 1, close);
}

export const LIGHT = declarations(block(':root'));
export const DARK = declarations(block("[data-theme='dark'],\n.brand-surface"));
/** O que o grafite troca em cima dos tokens do escuro. */
export const MATTE = new Map([
  ...DARK,
  ['--brand', LIGHT.get('--brand') ?? ''],
  ...declarations(block('.brand-surface')),
]);

/** Os nomes de todos os tokens que a base define (o que nenhum app pode definir de novo). */
export const TOKEN_NAMES = new Set([...LIGHT.keys(), ...DARK.keys()]);

export type Rgb = readonly [number, number, number];

export function parseColor(value: string): { rgb: Rgb; alpha: number } {
  const hex = /^#([0-9a-f]{6})$/i.exec(value);
  if (hex?.[1]) {
    const digits = hex[1];
    return {
      rgb: [0, 2, 4].map((index) => Number.parseInt(digits.slice(index, index + 2), 16)) as unknown as Rgb,
      alpha: 1,
    };
  }
  if (value.startsWith('rgb(') && value.endsWith(')')) {
    // `rgb(1 2 3)` ou `rgb(1 2 3 / 0.5)`.
    const [channels = '', alpha = '1'] = value.slice(4, -1).split('/');
    const [red, green, blue] = channels.trim().split(' ').map(Number);
    if ([red, green, blue, Number(alpha)].every((part) => Number.isFinite(part))) {
      return { rgb: [red ?? 0, green ?? 0, blue ?? 0], alpha: Number(alpha) };
    }
  }
  throw new Error(`cor que o teste não sabe ler: ${value}`);
}

export function token(theme: Map<string, string>, name: string): string {
  const value = theme.get(name);
  if (value === undefined) throw new Error(`token ${name} ausente`);
  return value;
}

/** A cor do token sobre um fundo opaco (o vidro translúcido se mistura com o que está atrás). */
export function over(theme: Map<string, string>, name: string, backdrop: Rgb): Rgb {
  const { rgb, alpha } = parseColor(token(theme, name));
  return rgb.map((channel, index) =>
    Math.round(channel * alpha + (backdrop[index] ?? 0) * (1 - alpha)),
  ) as unknown as Rgb;
}

export function solid(theme: Map<string, string>, name: string): Rgb {
  const { rgb, alpha } = parseColor(token(theme, name));
  if (alpha !== 1) throw new Error(`${name} precisa ser opaco`);
  return rgb;
}

export function luminance(color: Rgb): number {
  const [red = 0, green = 0, blue = 0] = color.map((value) => {
    const channel = value / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

export function contrast(a: Rgb, b: Rgb): number {
  const [light = 0, dark = 0] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}
