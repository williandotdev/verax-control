import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Riscos sobre a demonstração (`dev:mock`): o mapa de riscos (matriz 5×5, lista, sugestões da postura, revisão
 * trimestral) e o diagnóstico de maturidade (nota por função, comparação, reavaliação). A equipe da Verax registra; o
 * cliente vê e comenta. Sem violação de acessibilidade nos dois temas e sem rolagem de lado a 360 px.
 */

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

const asRole = (page: Page, role: string) =>
  page.addInitScript((value) => window.localStorage.setItem('verax.mock.role', value), role);

async function ready(page: Page, path: string) {
  await page.goto(path);
  await expect(page.getByRole('heading', { level: 1, name: 'Riscos' })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
}

test.describe('Riscos (modo mock)', () => {
  // Cada análise de acessibilidade leva alguns segundos, e o fluxo da Verax faz várias.
  test.slow();

  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  test('a Verax: a matriz filtra a lista, registra um risco, confirma uma sugestão e registra a revisão', async ({
    page,
  }) => {
    await asRole(page, 'admin_verax');
    await ready(page, '/riscos');
    const matrix = page.getByRole('table', { name: /Matriz de riscos/ });
    // Probabilidade 4 e impacto 5: a conta root sem MFA, crítico.
    const cell = matrix.locator('[data-cell="4-5"]');
    await expect(cell).toContainText('1');
    await expect(cell).toContainText('Crítico');
    await cell.click();
    await expect(cell).toHaveAttribute('aria-pressed', 'true');
    const table = page.getByRole('table', { name: 'Riscos do cliente' });
    await expect(table).toContainText('Conta root sem MFA');
    await expect(table).not.toContainText('Phishing');
    await page.getByRole('button', { name: 'Ver todos' }).click();
    await expect(table).toContainText('Phishing');

    // Registrar um risco novo.
    await page.getByRole('button', { name: 'Novo risco' }).click();
    const sheet = page.getByRole('dialog', { name: 'Novo risco' });
    await sheet.getByLabel('Título').fill('Senha compartilhada no cofre do time');
    await sheet.getByLabel('Responsável', { exact: true }).fill('Gerente de TI');
    await sheet.getByLabel('Probabilidade').selectOption('5');
    await sheet.getByLabel('Impacto').selectOption('5');
    expect(await violations(page)).toEqual([]);
    await sheet.getByRole('button', { name: 'Registrar risco' }).click();
    await expect(sheet).toBeHidden();
    await expect(table).toContainText('Senha compartilhada no cofre do time');
    await expect(matrix.locator('[data-cell="5-5"]')).toContainText('1');

    // Confirmar uma sugestão da postura.
    await page
      .getByRole('button', { name: 'Confirmar: Trilha do CloudTrail desligada em uma região' })
      .click();
    const suggestion = page.getByRole('dialog', { name: 'Confirmar sugestão' });
    await expect(suggestion.getByLabel('Título')).toHaveValue('Trilha do CloudTrail desligada em uma região');
    await suggestion.getByLabel('Responsável', { exact: true }).fill('DevOps');
    await suggestion.getByRole('button', { name: 'Confirmar risco' }).click();
    await expect(suggestion).toBeHidden();
    await expect(table).toContainText('Trilha do CloudTrail desligada em uma região');
    await expect(
      page.getByRole('button', { name: 'Confirmar: Trilha do CloudTrail desligada em uma região' }),
    ).toHaveCount(0);

    // A revisão trimestral: registra o que mudou desde a anterior.
    await page.getByRole('button', { name: 'Registrar revisão' }).click();
    const review = page.getByRole('dialog', { name: 'Registrar revisão' });
    await review.getByLabel('Observação (opcional)').fill('Revisão de dezembro com a direção.');
    await review.getByRole('button', { name: 'Registrar revisão' }).click();
    await expect(review).toBeHidden();
    await expect(page.getByText('Revisão de dezembro com a direção.')).toBeVisible();
    await expect(page.getByText(/Próxima revisão até/)).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('a Verax: a maturidade por função, a comparação e uma reavaliação', async ({ page }) => {
    await asRole(page, 'admin_verax');
    await ready(page, '/riscos?aba=maturidade');
    await expect(page.getByRole('link', { name: 'Maturidade' })).toHaveAttribute('aria-current', 'page');
    const meters = page.getByRole('meter');
    await expect(meters).toHaveCount(6);
    await expect(page.getByRole('meter', { name: 'Governar' })).toHaveAttribute('aria-valuetext', /de 5/);
    await expect(page.getByText(/desde a anterior/).first()).toBeVisible();
    await page.getByRole('button', { name: 'Nova reavaliação' }).click();
    const sheet = page.getByRole('dialog', { name: 'Nova reavaliação' });
    await sheet.getByLabel('Existe uma política de segurança aprovada pela direção?').selectOption('5');
    await expect(sheet.getByText('Política ajustada por indicadores e mudanças do negócio.')).toBeVisible();
    expect(await violations(page)).toEqual([]);
    await sheet.getByRole('button', { name: 'Salvar avaliação' }).click();
    await expect(sheet).toBeHidden();
    await expect(page.getByText(/^Reavaliação, /).first()).toBeVisible();
  });

  test('o cliente vê e comenta; quem só lê não comenta nem registra', async ({ page }) => {
    await asRole(page, 'analista_cliente');
    await ready(page, '/riscos');
    await expect(page.getByRole('button', { name: 'Novo risco' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Registrar revisão' })).toHaveCount(0);
    await page
      .getByRole('button', { name: /Conta root sem MFA/ })
      .first()
      .click();
    const sheet = page.getByRole('dialog', { name: 'Conta root sem MFA' });
    await expect(sheet.getByText('O token de MFA da root chega na semana que vem.')).toBeVisible();
    await sheet.getByLabel('Novo comentário').fill('Token cadastrado hoje.');
    await sheet.getByRole('button', { name: 'Comentar' }).click();
    await expect(sheet.getByText('Token cadastrado hoje.')).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('quem só lê vê o mapa e a maturidade, sem formulário', async ({ page }) => {
    await asRole(page, 'leitura');
    await ready(page, '/riscos');
    await page
      .getByRole('button', { name: /Conta root sem MFA/ })
      .first()
      .click();
    const sheet = page.getByRole('dialog', { name: 'Conta root sem MFA' });
    await expect(sheet.getByText('Gerente de TI', { exact: true })).toBeVisible();
    await expect(sheet.getByLabel('Novo comentário')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await page.getByRole('link', { name: 'Maturidade' }).click();
    await expect(page.getByRole('meter')).toHaveCount(6);
    await expect(page.getByRole('button', { name: 'Nova reavaliação' })).toHaveCount(0);
  });

  for (const theme of ['light', 'dark'] as const) {
    for (const path of ['/riscos', '/riscos?aba=maturidade']) {
      test(`${path} a 360 px (${theme === 'light' ? 'claro' : 'escuro'}): sem rolagem de lado e sem violação`, async ({
        page,
      }) => {
        await asRole(page, 'admin_verax');
        await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
        await page.setViewportSize({ width: 360, height: 900 });
        await ready(page, path);
        expect(
          await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
        ).toBeLessThanOrEqual(1);
        expect(await violations(page)).toEqual([]);
      });
    }
  }
});
