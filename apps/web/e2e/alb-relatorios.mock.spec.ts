import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Os relatórios padrão do balanceador (a aba "Balanceador" da tela Detecções), no navegador, sobre a demonstração
 * (`dev:mock`): a varredura aparece "Fora do padrão" com o motivo, o detalhe do endereço abre com a análise, a linha do
 * tempo e as ações; sem violação de acessibilidade (WCAG 2.2 AA) nos dois temas; e sem rolagem horizontal em 360 px.
 */

async function prepare(page: Page, theme?: 'light' | 'dark', role = 'analista_cliente') {
  await skipDemoTour(page);
  await page.addInitScript(
    ([chosenRole, chosenTheme]) => {
      window.localStorage.setItem('verax.mock.role', chosenRole);
      if (chosenTheme) window.localStorage.setItem('verax.theme', chosenTheme);
    },
    [role, theme ?? ''] as const,
  );
}

async function openTab(page: Page) {
  await page.goto('/?analise=balanceador');
  await expect(page.getByRole('heading', { level: 1, name: 'Detecções' })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Balanceador' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('region', { name: 'Tabela: Principais IPs' })).toBeVisible();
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

const row = (page: Page, address: string) => page.locator(`[data-address-row="${address}"]`);

test.describe('relatórios do balanceador (modo mock)', () => {
  test('a varredura aparece fora do padrão, com o motivo, e o detalhe abre', async ({ page }) => {
    test.setTimeout(60_000);
    await prepare(page);
    await openTab(page);
    const scan = row(page, '203.0.113.50');
    await expect(scan.getByText('Fora do padrão')).toBeVisible();
    await expect(scan.getByText(/^varredura: \d+% de 404 em \d+ rotas$/)).toBeVisible();
    // O monitor marcado como fonte confiável fica fora da análise; a CDN, numa linha só.
    await expect(row(page, '198.51.100.24').getByText('Fonte confiável')).toBeVisible();
    await expect(page.getByText('CDN ou proxy:')).toBeVisible();

    await scan.getByRole('button', { name: 'Abrir o detalhe de 203.0.113.50' }).click();
    const sheet = page.getByRole('dialog', { name: '203.0.113.50' });
    await expect(sheet).toBeVisible();
    await expect(sheet.getByRole('list', { name: 'Motivos' })).toContainText('varredura');
    await expect(sheet.getByRole('heading', { name: 'Por hora' })).toBeVisible();
    await expect(sheet.getByRole('heading', { name: 'Reputação' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(sheet).toBeHidden();
    // O foco volta para o endereço.
    await expect(scan.getByRole('button', { name: 'Abrir o detalhe de 203.0.113.50' })).toBeFocused();
  });

  test('a rajada, a tentativa de senha e o robô de hospedagem também', async ({ page }) => {
    test.setTimeout(60_000);
    await prepare(page);
    await openTab(page);
    await expect(row(page, '198.51.100.77').getByText(/^rajada:/)).toBeVisible();
    await expect(row(page, '203.0.113.61').getByText(/^tentativa de senha em massa:/)).toBeVisible();
    await expect(row(page, '198.51.100.140').getByText(/^hospedagem com volume de navegador:/)).toBeVisible();
    // Trocar o período e o balanceador mantém a tabela.
    const week = page
      .getByRole('group', { name: 'Período' })
      .getByRole('button', { name: '7 dias', exact: true });
    await week.click();
    await expect(week).toHaveAttribute('aria-pressed', 'true');
    await page.getByRole('combobox', { name: 'Balanceador' }).selectOption({ label: 'loja-alb (sa-east-1)' });
    await expect(row(page, '203.0.113.50').getByText('Fora do padrão')).toBeVisible();
  });

  test('o detalhe abre da lista de origens do mapa', async ({ page }) => {
    test.setTimeout(60_000);
    await page.setViewportSize({ width: 1280, height: 900 });
    await prepare(page);
    await page.addInitScript(() =>
      window.localStorage.setItem('verax:deteccoes:origens:demo-analista_cliente', 'aberto'),
    );
    await page.goto('/');
    const band = page.getByRole('region', { name: 'Origem das requisições' });
    await expect(band.locator('[data-world-map]')).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await band.getByText(/^Ver em tabela/).click();
    await band.locator('[data-suspects]').first().click();
    const origin = band.locator('[data-suspect-origins] [data-origin-row="203.0.113.12"]');
    await origin.getByRole('button', { name: /^Detalhes e ações/ }).click();
    await origin.getByRole('button', { name: 'Analisar endereço' }).click();
    const sheet = page.getByRole('dialog', { name: '203.0.113.12' });
    await expect(sheet).toBeVisible();
    await expect(sheet.getByText(/ferramenta de ataque: nuclei/)).toBeVisible();
  });

  for (const theme of ['light', 'dark'] as const) {
    for (const width of [360, 1280]) {
      test(`sem violação de acessibilidade (${theme}, ${width} px), com e sem o detalhe`, async ({
        page,
      }) => {
        test.setTimeout(60_000);
        await page.setViewportSize({ width, height: 900 });
        await prepare(page, theme);
        await openTab(page);
        await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
        expect(await violations(page)).toEqual([]);
        await noHorizontalScroll(page);
        await row(page, '203.0.113.50')
          .getByRole('button', { name: 'Abrir o detalhe de 203.0.113.50' })
          .click();
        const sheet = page.getByRole('dialog', { name: '203.0.113.50' });
        await expect(sheet.getByRole('heading', { name: 'Ações' })).toBeVisible();
        expect(await violations(page)).toEqual([]);
        await noHorizontalScroll(page);
      });
    }
  }
});
