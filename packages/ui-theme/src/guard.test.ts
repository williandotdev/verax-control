import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { TOKEN_NAMES } from './tokens.js';

/**
 * Guarda da base visual única: o painel e o console importam o `theme.css` e não definem token nenhum por conta
 * própria (cor, raio, sombra, vidro, fonte, escala). Assim, toda atualização de layout vale nos dois.
 */

const APPS = {
  painel: fileURLToPath(new URL('../../../apps/web', import.meta.url)),
  console: fileURLToPath(new URL('../../../apps/console', import.meta.url)),
} as const;

function cssFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : cssFiles(path);
    return entry.name.endsWith('.css') ? [path] : [];
  });
}

const read = (path: string) => readFileSync(path, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

describe('base visual num lugar só', () => {
  for (const [name, root] of Object.entries(APPS)) {
    it(`${name}: o index.css importa a base logo depois do Tailwind`, () => {
      const css = read(join(root, 'src', 'index.css'));
      expect(css).toMatch(/@import 'tailwindcss';\s*@import '@verax\/ui-theme\/theme\.css';/);
    });

    it(`${name}: depende do pacote da base`, () => {
      const manifest = JSON.parse(read(join(root, 'package.json'))) as {
        dependencies?: Record<string, string>;
      };
      expect(manifest.dependencies?.['@verax/ui-theme']).toBe('workspace:*');
    });

    it(`${name}: nenhum CSS do app define token, tema, variante de tema ou fonte`, () => {
      const files = cssFiles(join(root, 'src'));
      expect(files.length).toBeGreaterThan(0);
      for (const file of files) {
        const css = read(file);
        const defined = [...css.matchAll(/(--[a-z0-9-]+)\s*:/g)]
          .map(([, token]) => token ?? '')
          .filter((token) => TOKEN_NAMES.has(token) || /^--(color|radius|shadow|font|text)-/.test(token));
        expect(defined, file).toEqual([]);
        expect(css, file).not.toMatch(/@theme\b|@custom-variant|:root\s*[{,]|\[data-theme|@font-face/);
      }
    });
  }
});
