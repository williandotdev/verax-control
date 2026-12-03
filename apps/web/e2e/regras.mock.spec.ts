import { expect, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Regras de detecção do cliente na demonstração (`dev:mock`): a tela abre com as regras e as listas fictícias da Alfa
 * (`src/mocks/detection-rules-handlers.ts`). A equipe da Verax cadastra; o administrador do cliente só lê.
 */

test.describe('regras de detecção do cliente (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  test('a equipe da Verax vê as regras, as listas e os valores fictícios', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
    await page.goto('/cadastros/regras');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Regras de detecção do cliente' }),
    ).toBeVisible();
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await expect(rules.getByText('Força bruta no login')).toBeVisible();
    await expect(rules.getByText(/^\/api\/checkout/)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Nova regra' })).toBeVisible();
    const lists = page.getByRole('table', { name: 'Listas das regras do cliente' });
    await lists.getByRole('button', { name: 'IOCs do incidente de novembro' }).click();
    const sheet = page.getByRole('dialog', { name: 'IOCs do incidente de novembro' });
    await expect(sheet.getByText('203.0.113.77/32')).toBeVisible();
    await expect(sheet.getByRole('button', { name: 'Incluir' })).toBeVisible();
  });

  test('o administrador do cliente só lê', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/cadastros/regras');
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await expect(rules.getByText('Endereços do incidente de novembro')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Nova regra' })).toHaveCount(0);
  });
});
