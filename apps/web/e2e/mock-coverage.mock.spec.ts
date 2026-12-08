import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * A demonstração inteira sem pedido à API que o mock não atenda: cada tela do menu e os detalhes principais (incidente,
 * alerta, caso, conta AWS em cada aba, projeto da GCP, conta do Cloudflare, ataques web do ALB, auditoria), para a
 * equipe da Verax e para o administrador do cliente. O último handler do mock avisa no console cada pedido à API que
 * ninguém respondeu (o pedido segue como antes): este teste junta esses avisos e falha com a lista. A resposta fora do contrato
 * aparece na tela como "Resposta inesperada do servidor" e também falha. Uma tela nova que chame uma rota sem mock
 * quebra aqui, e não na apresentação.
 */

const INCIDENT = '018f2c1e-0000-7000-8000-0000000a0001';
const FINDING = '018f2c1e-0000-7000-8000-000000001001';
/** Um alerta de força bruta do ALB (a evidência com os logs de acesso). */
const ALB_FINDING = '018f2c1e-0000-7000-8000-00000000101b';
const AUDIT_ENTRY = '018f2c1e-0000-7000-8000-0000000d0002';
const AWS_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0001';
const GCP_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0004';
const CLOUDFLARE_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0005';
const AWS_TABS = ['visao-geral', 'fontes', 'autorizar', 'regioes', 'ataques-web', 'conexao', 'avancado'];

/** As telas de quem administra o cliente (a equipe da Verax vê também as do grupo Verax). */
const CLIENT_PATHS = [
  '/',
  '/?visao=casos',
  '/?visao=alertas',
  '/?visao=incidentes',
  '/?visao=vulnerabilidades',
  // O MITRE é a terceira faixa da tela (em `/`); o Resumo e a Resposta a incidentes estão no relatório executivo.
  '/?analise=regras',
  '/?analise=entidades',
  '/?analise=balanceador',
  `/?incidente=${INCIDENT}`,
  `/?alerta=${FINDING}`,
  `/?alerta=${ALB_FINDING}`,
  '/postura',
  '/postura?severidade=critical',
  '/correcoes',
  '/correcoes?visao=meses',
  '/riscos',
  '/riscos?aba=maturidade',
  ...['users', 'keys', 'instances', 'buckets', 'security-groups'].map((tab) => `/ativos?aba=${tab}`),
  '/acessos',
  '/cadastros/contas',
  ...AWS_TABS.map((tab) => `/cadastros/contas?conta=${AWS_ACCOUNT}&aba=${tab}`),
  `/cadastros/contas?conta=${GCP_ACCOUNT}`,
  `/cadastros/contas?conta=${CLOUDFLARE_ACCOUNT}`,
  '/cadastros/agentes',
  '/cadastros/protecao',
  '/cadastros/excecoes',
  '/cadastros/regras',
  '/cadastros/usuarios',
  '/cadastros/plano',
  '/cadastros/escalonamento',
  '/auditoria',
  `/auditoria?registro=${AUDIT_ENTRY}`,
  '/minha-conta',
];
const VERAX_PATHS = [...CLIENT_PATHS, '/cadastros/clientes', '/alertas-sem-dono'];

/** O aviso do último handler do mock (`src/mocks/handlers.ts`, `MOCK_UNHANDLED_PREFIX`). */
const UNHANDLED = '[verax-mock] sem handler:';

/** Os pedidos à API sem handler (`MÉTODO /v1/...`) e os erros de página, enquanto a página vive. */
function watch(page: Page): { unhandled: Set<string>; errors: string[] } {
  const unhandled = new Set<string>();
  const errors: string[] = [];
  page.on('console', (message) => {
    const text = message.text();
    if (text.startsWith(UNHANDLED)) unhandled.add(text.slice(UNHANDLED.length).trim());
  });
  page.on('pageerror', (error) => errors.push(error.message));
  return { unhandled, errors };
}

/** Abre a tela e espera os pedidos dela; uma resposta fora do contrato vira erro com o endereço. */
async function visit(page: Page, path: string, broken: string[]): Promise<void> {
  await page.goto(path);
  await expect(page.locator('main')).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await page.waitForLoadState('networkidle');
  if ((await page.getByText('Resposta inesperada do servidor').count()) > 0) broken.push(path);
}

for (const [role, paths] of [
  ['admin_verax', VERAX_PATHS],
  ['admin_cliente', CLIENT_PATHS],
] as const) {
  test(`${role}: nenhuma tela da demonstração pede à API o que o mock não atende`, async ({ page }) => {
    test.setTimeout(240_000);
    await page.addInitScript((value) => window.localStorage.setItem('verax.mock.role', value), role);
    await skipDemoTour(page);
    const { unhandled, errors } = watch(page);
    const broken: string[] = [];
    for (const path of paths) await visit(page, path, broken);

    // O detalhe de um caso (o primeiro da lista).
    await visit(page, '/?visao=casos', broken);
    await page
      .getByRole('button', { name: /^Abrir o caso:/ })
      .first()
      .click();
    await expect(
      page.getByRole('button', { name: /^(?:Alertas do caso|Voltar|Fechar)/ }).first(),
    ).toBeVisible();
    await page.waitForLoadState('networkidle');

    expect([...unhandled].sort(), 'pedidos sem handler no mock').toEqual([]);
    expect(broken, 'telas com resposta fora do contrato').toEqual([]);
    expect(errors, 'erros de página').toEqual([]);
  });
}
