import { describe, expect, it } from 'vitest';
import viewerRequestCode from '../../../infra/aws/envs/panel/functions/viewer-request.js?raw';
import viewerResponseCode from '../../../infra/aws/envs/panel/functions/viewer-response.js?raw';
import { firebaseHostingConfig } from './hosting';
import { PANEL_DOMAIN } from './lib/tenant-address';

/**
 * O painel na CloudFront (infra/aws/envs/panel, a saída da GCP): as duas funções da distribuição repetem o que o
 * Firebase Hosting fazia com a configuração do build único. Aqui, a ligação com a fonte: uma mudança na CSP, nos
 * cabeçalhos, no cache, na reescrita ou no domínio dos painéis falha até a função ser gerada de novo (e o Terraform,
 * aplicado). O comportamento das funções é testado em scripts/panel-cloudfront-function.test.mjs.
 */

/** O modelo de `VITE_API_URL` do build único, o mesmo do workflow `Versão do nó`. */
const TEMPLATE = 'https://api-{tenant}.veraxsistemas.com.br';
const REGENERATE =
  "gere a função de novo: VITE_API_URL='https://api-{tenant}.veraxsistemas.com.br' pnpm --filter @verax/web build " +
  'e node scripts/panel-cloudfront-function.mjs apps/web/dist-hosting.json';

describe('painel na CloudFront', () => {
  it('a viewer-response tem, byte a byte, os cabeçalhos da configuração do Firebase Hosting', () => {
    const lines = viewerResponseCode.split('\n').filter((line) => line.startsWith('var HEADER_RULES = '));
    expect(lines, REGENERATE).toEqual([
      `var HEADER_RULES = ${JSON.stringify(firebaseHostingConfig(TEMPLATE).headers)};`,
    ]);
  });

  it('a única reescrita é a da aplicação de página única, que a viewer-request implementa', () => {
    expect(firebaseHostingConfig(TEMPLATE).rewrites).toEqual([{ glob: '**', path: '/index.html' }]);
  });

  it('as duas funções tiram o cliente do domínio dos painéis', () => {
    for (const code of [viewerRequestCode, viewerResponseCode]) {
      expect(code).toContain(`\nvar PANEL_DOMAIN = '${PANEL_DOMAIN}';\n`);
    }
  });
});
