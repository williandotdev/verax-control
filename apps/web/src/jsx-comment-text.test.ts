import ts from 'typescript';
import { describe, expect, it } from 'vitest';

/**
 * Um `// comentário` solto entre as tags do JSX não é comentário: o React mostra o texto na tela (08/12/2026, "Rola por
 * dentro no celular..." apareceu na tabela dos relatórios). O ESLint daqui não tem a regra do plugin do React para isso,
 * então este teste lê os `.tsx` do painel e do console e acusa o texto JSX que começa com `//` ou `/*`.
 */
const SOURCES = {
  ...import.meta.glob<string>('./**/*.tsx', { query: '?raw', import: 'default', eager: true }),
  ...import.meta.glob<string>('../../console/src/**/*.tsx', {
    query: '?raw',
    import: 'default',
    eager: true,
  }),
};

function commentTextNodes(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found: string[] = [];
  const visit = (node: ts.Node) => {
    if (node.kind === ts.SyntaxKind.JsxText) {
      const line = node
        .getText(source)
        .split('\n')
        .find((part) => /^\s*(\/\/|\/\*)/.test(part));
      if (line !== undefined) {
        const { line: at } = source.getLineAndCharacterOfPosition(node.getStart(source));
        found.push(`${path}:${at + 1}: ${line.trim()}`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

describe('comentário que vira texto na tela', () => {
  it('lê os dois apps (painel e console)', () => {
    const paths = Object.keys(SOURCES);
    expect(paths.some((path) => path.startsWith('../../console/'))).toBe(true);
    expect(paths.filter((path) => path.startsWith('./')).length).toBeGreaterThan(100);
  });

  it('nenhum texto JSX começa com // ou /* (use {/* ... */})', () => {
    expect(Object.entries(SOURCES).flatMap(([path, text]) => commentTextNodes(path, text))).toEqual([]);
  });
});
