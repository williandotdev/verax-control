import { fileURLToPath } from 'node:url';
import swc from 'unplugin-swc';
import { configDefaults, defineConfig } from 'vitest/config';
import { splitTestFiles, TEST_INCLUDE } from './test/support/test-groups.js';

// Dois grupos, sem lista à mão (test/support/test-groups.ts): `db` chega ao banco de teste; `unit` roda sem Postgres.
// `pnpm test` roda os dois (o CI usa este); `pnpm test:unit` roda só o `unit`, na máquina de desenvolvimento.
const dbTests = splitTestFiles(fileURLToPath(new URL('.', import.meta.url))).db;

export default defineConfig({
  // SWC é necessário porque o NestJS depende de emitDecoratorMetadata, que o transformador padrão do Vite não gera.
  plugins: [swc.vite({ module: { type: 'es6' } })],
  resolve: {
    alias: {
      '@verax/shared': fileURLToPath(new URL('../../packages/shared/src/index.ts', import.meta.url)),
      '@verax/vault-envelope': fileURLToPath(
        new URL('../../packages/vault-envelope/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    environment: 'node',
    // Login faz hash de senha (scrypt) de propósito lento; com a suíte em paralelo, 5 s não bastam.
    testTimeout: 30_000,
    // Cada arquivo sobe a API inteira com pool de conexões: poucos processos em paralelo evitam estourar
    // conexões do Postgres e memória (falha intermitente de worker observada com o padrão de 11).
    maxWorkers: 4,
    hookTimeout: 30_000,
    projects: [
      {
        extends: true,
        test: { name: 'unit', include: TEST_INCLUDE, exclude: [...configDefaults.exclude, ...dbTests] },
      },
      {
        extends: true,
        test: {
          name: 'db',
          include: dbTests,
          // Aplica as migrations no banco de teste (TEST_DATABASE_URL) antes dos testes deste grupo. Sem a variável,
          // falha: o grupo nunca é pulado em silêncio.
          globalSetup: ['test/support/global-setup.ts'],
        },
      },
    ],
  },
});
