import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Prazo de orientação do incidente crítico (08/12/2026) na demonstração (`dev:mock`): os três críticos do Alfa (dentro
 * do prazo, atrasado e cumprido) com o selo na lista de incidentes; o detalhe com o prazo, que o cliente só lê; e, para a
 * equipe da Verax, a fila "Críticos aguardando orientação" e "Registrar orientação". Sem violação de acessibilidade nos
 * dois temas e sem rolagem de lado em 360 px.
 */

const CHAVE = /^Abrir o incidente: Atividade suspeita com a chave de acesso/;

async function openIncidents(page: Page) {
  await page.goto('/?visao=incidentes');
  await expect(page.getByRole('heading', { level: 1, name: 'Detecções' })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
}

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

test.describe('prazo de orientação do incidente crítico (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    // A primeira carga do servidor de desenvolvimento é lenta (partida a frio).
    test.setTimeout(90_000);
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.cases', 'off'));
    await skipDemoTour(page);
  });

  test('o cliente vê o selo na lista e o prazo no detalhe, sem registrar', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.setViewportSize({ width: 1440, height: 900 });
    await openIncidents(page);
    const list = page.getByRole('table', { name: /^Incidentes do cliente/ });
    await expect(
      list
        .getByText(/^Orientação: faltam .* úteis$/)
        .filter({ visible: true })
        .first(),
    ).toBeVisible();
    await expect(
      list
        .getByText(/^Orientação atrasada .* úteis$/)
        .filter({ visible: true })
        .first(),
    ).toBeVisible();
    await expect(
      list
        .getByText(/^Orientação cumprida em 1 h 30 min úteis$/)
        .filter({ visible: true })
        .first(),
    ).toBeVisible();
    await expect(page.getByRole('heading', { name: /^Críticos aguardando orientação/ })).toHaveCount(0);

    await list.getByRole('button', { name: CHAVE }).click();
    const detail = page.getByRole('dialog');
    await expect(detail.getByRole('heading', { name: /^Orientação até \d{2}\/\d{2}\/\d{4}/ })).toBeVisible();
    await expect(detail.getByText('Aguardando a orientação da equipe Verax.')).toBeVisible();
    await expect(detail.getByRole('button', { name: 'Registrar orientação' })).toHaveCount(0);
  });

  for (const theme of ['light', 'dark'] as const) {
    test(`a Verax vê a fila e registra a orientação (${theme === 'light' ? 'claro' : 'escuro'}): sem violação de acessibilidade`, async ({
      page,
    }) => {
      await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
      await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
      await page.setViewportSize({ width: 1440, height: 900 });
      await openIncidents(page);
      const queue = page.getByRole('region', { name: /^Críticos aguardando orientação/ });
      await expect(queue.getByRole('heading')).toHaveText('Críticos aguardando orientação (1)');
      expect(await violations(page)).toEqual([]);

      await queue.getByRole('button', { name: CHAVE }).click();
      const detail = page.getByRole('dialog');
      const field = detail.getByLabel('Orientação ao cliente');
      await expect(detail.getByRole('button', { name: 'Registrar orientação' })).toBeDisabled();
      await field.fill('Desativem a chave do deploy-bot e religuem a trilha do CloudTrail.');
      expect(await violations(page)).toEqual([]);
      await detail.getByRole('button', { name: 'Registrar orientação' }).click();
      await expect(
        detail.getByText('Desativem a chave do deploy-bot e religuem a trilha do CloudTrail.'),
      ).toBeVisible();
      await expect(detail.getByText(/^Orientação cumprida em .* úteis$/)).toBeVisible();
      await expect(detail.getByRole('button', { name: 'Registrar orientação' })).toHaveCount(0);
      await page.keyboard.press('Escape');
      await expect(queue.getByRole('heading')).toHaveText('Críticos aguardando orientação (0)');
    });
  }

  test('em 360 px: a lista, a fila e o detalhe sem rolagem de lado', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
    await page.setViewportSize({ width: 360, height: 800 });
    await openIncidents(page);
    await expect(page.getByRole('region', { name: /^Críticos aguardando orientação/ })).toBeVisible();
    await noHorizontalScroll(page);
    await page
      .getByRole('region', { name: /^Críticos aguardando orientação/ })
      .getByRole('button', { name: CHAVE })
      .click();
    await expect(page.getByRole('dialog').getByLabel('Orientação ao cliente')).toBeVisible();
    await noHorizontalScroll(page);
    expect(await violations(page)).toEqual([]);
  });
});
