import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Triagem mais certeira (03/12/2026), sobre a demonstração (`dev:mock`): a severidade ajustada pelo desfecho no detalhe do
 * alerta (a original visível e o porquê), o motivo obrigatório ao fechar e a qualidade das regras na análise "Regras"; sem
 * violação de acessibilidade (WCAG 2.2 AA) nos dois temas e sem rolagem de lado.
 */

/** "WAF bloqueou rajada de tentativas de SQL injection": alta, rebaixada de crítica. */
const WAF_ALERT = '018f2c1e-0000-7000-8000-00000000100b';
/** "Login no console com falha": novo, fora de incidente. */
const LOGIN_ALERT = '018f2c1e-0000-7000-8000-000000001014';
/** "Login do usuário root no console": país e rede novos para o cliente (o histórico dele). */
const ROOT_LOGIN_ALERT = '018f2c1e-0000-7000-8000-000000001004';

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

test.describe('Triagem: desfecho e motivo do fechamento (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      window.localStorage.setItem('verax.mock.role', 'admin_cliente');
      window.localStorage.setItem('verax.mock.cases', 'off');
    });
    await skipDemoTour(page);
  });

  for (const theme of ['light', 'dark'] as const) {
    for (const width of [360, 1280] as const) {
      test(`severidade ajustada no detalhe (${theme === 'light' ? 'claro' : 'escuro'}, ${width} px)`, async ({
        page,
      }) => {
        test.setTimeout(60_000);
        await page.setViewportSize({ width, height: 900 });
        await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
        await page.goto(`/?alerta=${WAF_ALERT}`);
        const section = page.getByRole('region', { name: 'Severidade e desfecho' });
        await expect(section).toContainText('Severidade rebaixada pelo desfecho');
        await expect(section).toContainText('pela regra:');
        await expect(section).toContainText('Crítico');
        await expect(section).toContainText('O WAF barrou a requisição (BLOCK)');
        await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
        expect(await violations(page)).toEqual([]);
        await noHorizontalScroll(page);
      });
    }
  }

  for (const theme of ['light', 'dark'] as const) {
    test(`novo para este cliente no detalhe (${theme === 'light' ? 'claro' : 'escuro'}, 360 px)`, async ({
      page,
    }) => {
      test.setTimeout(60_000);
      await page.setViewportSize({ width: 360, height: 900 });
      await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
      await page.goto(`/?alerta=${ROOT_LOGIN_ALERT}`);
      const section = page.getByRole('region', { name: 'Severidade e desfecho' });
      await expect(section.getByText('Novo para este cliente:')).toBeVisible();
      await expect(section).toContainText('país do login, rede (ASN) do login');
      await expect(section).toContainText('Primeiro login no console deste cliente vindo deste país (US).');
      // Alto pela regra, e o sinal fraco não leva a crítico: a severidade fica.
      await expect(section).toContainText('Severidade mantida');
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
      expect(await violations(page)).toEqual([]);
      await noHorizontalScroll(page);
    });
  }

  test('fechar pede o motivo; o motivo aparece no alerta', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto(`/?alerta=${LOGIN_ALERT}`);
    await page.getByRole('button', { name: 'É esperado (falso positivo)' }).click();
    const choice = page.getByRole('group', { name: /Por que marcar como legítimo/ });
    await expect(choice).toBeVisible();
    const confirm = choice.getByRole('button', { name: 'Confirmar' });
    await expect(confirm).toBeDisabled();
    await choice.getByRole('radio', { name: /Falso positivo/ }).check();
    expect(await violations(page)).toEqual([]);
    await confirm.click();
    await expect(choice).toHaveCount(0);
    const section = page.getByRole('region', { name: 'Severidade e desfecho' });
    await expect(section).toContainText('Motivo do fechamento: Falso positivo');
  });

  test('a qualidade das regras na análise "Regras"', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.goto('/?analise=regras');
    await expect(page.getByText('Qualidade das regras', { exact: true }).first()).toBeVisible();
    await expect(page.getByRole('region', { name: 'Sugestões de exceção' })).toContainText(
      'Nada é criado sozinho',
    );
    expect(await violations(page)).toEqual([]);
    await noHorizontalScroll(page);
  });
});
