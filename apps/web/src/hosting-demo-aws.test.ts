import { describe, expect, it } from 'vitest';
import headersJson from '../../../infra/aws/envs/demo/headers.json?raw';
import viewerRequestCode from '../../../infra/aws/envs/demo/functions/viewer-request.js?raw';
import panelViewerRequestCode from '../../../infra/aws/envs/panel/functions/viewer-request.js?raw';
import { firebaseHostingConfig } from './hosting';

/**
 * A demonstração na CloudFront (infra/aws/envs/demo, a saída da GCP): a response headers policy da distribuição vem do
 * headers.json, e a função viewer-request repete a reescrita do Firebase Hosting. Aqui, a ligação com a fonte: uma
 * mudança na CSP ou nos cabeçalhos do build falha até o headers.json ser refeito (e o Terraform, aplicado); o deploy
 * (scripts/demo-deploy-s3.sh) faz a mesma conferência antes de enviar qualquer arquivo. O comportamento da função é
 * testado em scripts/demo-cloudfront-function.test.mjs.
 */

/** A API da demonstração: a própria origem (DEMO_DOMAIN do workflow painel.yml). */
const DEMO_URL = 'https://control.veraxsistemas.com.br';

describe('demonstração na CloudFront', () => {
  it('o headers.json tem, na ordem, os cabeçalhos de segurança do build (sem o Cache-Control)', () => {
    const [all] = firebaseHostingConfig(DEMO_URL).headers;
    const { 'Cache-Control': cache, ...security } = all?.headers ?? {};
    expect(cache).toBe('no-cache');
    expect(
      headersJson,
      'refaça infra/aws/envs/demo/headers.json com os cabeçalhos do build e aplique o envs/demo',
    ).toBe(`${JSON.stringify(security, null, 2)}\n`);
  });

  it('a única reescrita é a da aplicação de página única, que a viewer-request implementa', () => {
    expect(firebaseHostingConfig(DEMO_URL).rewrites).toEqual([{ glob: '**', path: '/index.html' }]);
  });

  it('a função usa a mesma lista de extensões da função dos painéis e serve só o endereço da demonstração', () => {
    const extensions = (code: string) => /var FILE_EXTENSIONS = \[[^\]]*\]/.exec(code)?.[0];
    expect(extensions(viewerRequestCode)).toBeDefined();
    expect(extensions(viewerRequestCode)).toBe(extensions(panelViewerRequestCode));
    expect(viewerRequestCode).toContain(`\nvar DEMO_HOST = '${new URL(DEMO_URL).host}';\n`);
  });
});
