import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

/** Onde ficam os testes da API (relativo a `apps/api`), nos dois grupos. */
export const TEST_INCLUDE = ['src/**/*.test.ts', 'test/**/*.test.ts'];

/**
 * O que liga um arquivo ao banco de teste: a URL que o `global-setup.ts` entrega (`inject('testDatabaseUrl')`) ou a
 * variável lida direto. Hoje aparece no `create-app.ts`, no `own-database.ts` e nos testes que abrem conexão própria.
 */
const DATABASE_MARKER = /\btestDatabaseUrl\b|\bTEST_DATABASE_URL\b/;

/** Imports relativos: `from './x.js'`, `import './x.js'` e `import('./x.js')`. */
const RELATIVE_IMPORT = /(?:\bfrom|\bimport)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g;

export interface TestGroups {
  /** Testes que chegam ao banco de teste: rodam só com `TEST_DATABASE_URL` (no CI, com o Postgres do job). */
  db: string[];
  /** Todo o resto: roda sem Postgres e sem Docker (`pnpm --filter @verax/api test:unit`). */
  unit: string[];
}

function listTestFiles(apiDir: string): string[] {
  const files: string[] = [];
  for (const root of ['src', 'test']) {
    for (const entry of readdirSync(join(apiDir, root), { recursive: true, encoding: 'utf8' })) {
      if (entry.endsWith('.test.ts')) {
        files.push(join(apiDir, root, entry));
      }
    }
  }
  return files.sort();
}

/** O arquivo `.ts` de um import relativo (os imports usam `.js`, como pede o ESM do Node). */
function resolveImport(from: string, specifier: string): string | undefined {
  const target = resolve(dirname(from), specifier);
  const candidates = target.endsWith('.js')
    ? [`${target.slice(0, -3)}.ts`, target]
    : [target, `${target}.ts`, join(target, 'index.ts')];
  return candidates.find((candidate) => existsSync(candidate) && statSync(candidate).isFile());
}

/**
 * Separa os testes da API em dois grupos, sem lista à mão: vai para `db` o arquivo de teste que, por ele mesmo ou pelos
 * imports relativos que caem em `test/` (o suporte e as fixtures, seguidos em cadeia), chega ao marcador do banco. Um
 * teste novo que sobe a API com `createTestApp` ou cria um banco próprio cai em `db` sozinho. O grupo `unit` é sempre
 * "todos menos os do banco", então a soma dos dois é a suíte inteira.
 *
 * Se um teste do grupo `unit` usar o banco por outro caminho, ele quebra alto, nunca passa em silêncio: o grupo `unit`
 * não tem o `global-setup.ts`, então o `inject('testDatabaseUrl')` volta vazio, também no CI.
 */
export function splitTestFiles(apiDir: string): TestGroups {
  const testDir = join(apiDir, 'test') + sep;
  const sources = new Map<string, string>();
  const read = (file: string): string => {
    let source = sources.get(file);
    if (source === undefined) {
      source = readFileSync(file, 'utf8');
      sources.set(file, source);
    }
    return source;
  };

  const reachesDatabase = (testFile: string): boolean => {
    const seen = new Set<string>([testFile]);
    const pending = [testFile];
    for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
      const source = read(file);
      if (DATABASE_MARKER.test(source)) {
        return true;
      }
      for (const match of source.matchAll(RELATIVE_IMPORT)) {
        const imported = resolveImport(file, match[1] ?? '');
        if (imported !== undefined && imported.startsWith(testDir) && !seen.has(imported)) {
          seen.add(imported);
          pending.push(imported);
        }
      }
    }
    return false;
  };

  const groups: TestGroups = { db: [], unit: [] };
  for (const file of listTestFiles(apiDir)) {
    const path = relative(apiDir, file).split(sep).join('/');
    groups[reachesDatabase(file) ? 'db' : 'unit'].push(path);
  }
  if (groups.db.length === 0) {
    // O marcador mudou de nome e ninguém atualizou aqui: melhor parar do que mandar todo mundo para o grupo sem banco.
    throw new Error(
      'Nenhum teste com banco encontrado: confira o marcador em apps/api/test/support/test-groups.ts.',
    );
  }
  return groups;
}
