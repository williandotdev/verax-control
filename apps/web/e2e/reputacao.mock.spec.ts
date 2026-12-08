import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Reputação do IP de origem (03/12/2026), sobre a demonstração (`dev:mock`): no detalhe do alerta, as listas em que o IP
 * aparece, a rede e o tipo dela, o aviso de IP compartilhado (CGNAT) e o motivo na severidade; sem violação de
 * acessibilidade (WCAG 2.2 AA) nos dois temas e sem rolagem de lado.
 */

/** "Força bruta numa rota de login por um mesmo endereço" (ALB, alto): IP numa rede da Spamhaus DROP, numa hospedagem. */
const DROP_ALERT = '018f2c1e-0000-7000-8000-00000000101b';
/** "Login do usuário root no console" (alto): IP de saída do Tor. */
const TOR_ALERT = '018f2c1e-0000-7000-8000-000000001004';
/** "Login no console com falha": IP de operadora móvel. */
const MOBILE_ALERT = '018f2c1e-0000-7000-8000-000000001014';
/** "Instância consultando domínio de mineração de criptomoeda" (GuardDuty): sem IP de origem. */
const NO_IP_ALERT = '018f2c1e-0000-7000-8000-000000001008';

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

const noHorizontalScroll = async (page: Page) =>
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
  ).toBeLessThanOrEqual(1);

const reputationOf = (page: Page) => page.getByRole('region', { name: 'Reputação do IP de origem' });

test.describe('Reputação do IP de origem (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      window.localStorage.setItem('verax.mock.role', 'admin_cliente');
      window.localStorage.setItem('verax.mock.cases', 'off');
    });
    await skipDemoTour(page);
  });

  for (const theme of ['light', 'dark'] as const) {
    for (const width of [360, 1280] as const) {
      test(`IP numa lista pública (${theme === 'light' ? 'claro' : 'escuro'}, ${width} px)`, async ({
        page,
      }) => {
        test.setTimeout(60_000);
        await page.setViewportSize({ width, height: 900 });
        await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
        await page.goto(`/?alerta=${DROP_ALERT}`);
        const section = reputationOf(page);
        await expect(section).toContainText('Spamhaus DROP');
        await expect(section).toContainText('redes sequestradas ou de operadores criminosos');
        await expect(section).toContainText('AS64500 · Hospedagem Exemplo Ltda');
        await expect(section).toContainText('Nuvem ou hospedagem');
        await expect(section).toContainText('nenhum endereço sai dele');
        await expect(section).not.toContainText('Possível IP compartilhado');
        await expect(page.getByRole('region', { name: 'Severidade e desfecho' })).toContainText(
          'O IP de origem está na lista Spamhaus DROP',
        );
        await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
        expect(await violations(page)).toEqual([]);
        await noHorizontalScroll(page);
      });
    }
  }

  test('saída do Tor', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(`/?alerta=${TOR_ALERT}`);
    await expect(reputationOf(page)).toContainText('Saída do Tor');
    await expect(page.getByRole('region', { name: 'Severidade e desfecho' })).toContainText(
      'era uma saída da rede Tor',
    );
  });

  test('operadora móvel: o aviso de IP compartilhado (CGNAT)', async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize({ width: 360, height: 900 });
    await page.goto(`/?alerta=${MOBILE_ALERT}`);
    const section = reputationOf(page);
    await expect(section).toContainText('Operadora móvel');
    await expect(section).toContainText('Em nenhuma lista pública');
    await expect(section).toContainText('Possível IP compartilhado (CGNAT).');
    expect(await violations(page)).toEqual([]);
    await noHorizontalScroll(page);
  });

  test('sem IP de origem, a seção não aparece', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(`/?alerta=${NO_IP_ALERT}`);
    // Dentro do diálogo: o radar da página também tem um link com esse título, escondido, e pegá-lo antes deixava o teste instável.
    const dialog = page.getByRole('dialog', {
      name: 'Instância consultando domínio de mineração de criptomoeda',
    });
    await expect(dialog).toBeVisible();
    // A seção do alerta (a faixa do MITRE da tela, 08/12/2026, fica por trás da janela).
    await expect(dialog.getByRole('region', { name: 'MITRE ATT&CK' })).toBeVisible();
    await expect(reputationOf(page)).toHaveCount(0);
  });
});
