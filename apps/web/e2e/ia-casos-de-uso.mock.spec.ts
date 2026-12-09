import { expect, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * A conversa com a IA na tela "Casos de uso" na demonstração (`src/mocks/detection-ai-handlers.ts`): a resposta é fixa,
 * com uma proposta de cada tipo, e nada sai do navegador. "Implementar" abre o formulário de sempre já preenchido.
 * `localStorage['verax.mock.detection-ai']` troca o cenário: `limit` (o limite do mês acabou), `off` e `old` (sem barra).
 */

test.describe('conversa com a IA nos casos de uso (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  test('o administrador do cliente pergunta, vê as propostas e implementa os parâmetros', async ({
    page,
  }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/cadastros/regras');
    const bar = page.getByRole('region', { name: 'Conversar com a IA' });
    await bar.getByLabel('Sua pergunta').fill('O login gera muitos falsos positivos. O que ajustar?');
    await bar.getByRole('button', { name: 'Enviar' }).click();
    await expect(bar.getByText(/Resposta de demonstração/)).toBeVisible();
    const cards = bar.getByRole('list', { name: 'Propostas da IA' });
    await expect(cards.getByRole('listitem')).toHaveCount(4);
    await cards
      .getByRole('listitem')
      .filter({ hasText: 'Ajustar “Força bruta e adivinhação de senha”' })
      .getByRole('button', { name: 'Implementar' })
      .click();
    const sheet = page.getByRole('dialog', { name: 'Força bruta e adivinhação de senha' });
    await expect(sheet.getByLabel('Falhas antes do sucesso', { exact: false })).toHaveValue('15');
    await sheet.getByRole('button', { name: 'Implementar' }).click();
    await expect(sheet).toBeHidden();
    await expect(page.getByRole('list', { name: 'Casos de uso ajustados' })).toContainText(
      'erra o login 15 vezes',
    );
    // O caso novo vira pedido à Verax, revisado antes de mandar.
    await cards
      .getByRole('listitem')
      .filter({ hasText: 'Caso novo para a Verax' })
      .getByRole('button', { name: 'Implementar' })
      .click();
    const request = page.getByRole('dialog', { name: 'Pedir caso de uso novo à Verax' });
    await request.getByRole('button', { name: 'Pedir à Verax' }).click();
    await expect(request.getByText(/Pedido enviado/)).toBeVisible();
  });

  test('com o limite do mês usado, a barra só avisa', async ({ page }) => {
    await page.addInitScript(() => {
      window.localStorage.setItem('verax.mock.role', 'admin_cliente');
      window.localStorage.setItem('verax.mock.detection-ai', 'limit');
    });
    await page.goto('/cadastros/regras');
    const bar = page.getByRole('region', { name: 'Conversar com a IA' });
    await expect(bar.getByText(/O limite de uso da IA deste mês acabou/)).toBeVisible();
    await expect(bar.getByLabel('Sua pergunta')).toHaveCount(0);
  });

  test('num servidor de antes, a tela segue sem a barra', async ({ page }) => {
    await page.addInitScript(() => {
      window.localStorage.setItem('verax.mock.role', 'admin_verax');
      window.localStorage.setItem('verax.mock.detection-ai', 'old');
    });
    await page.goto('/cadastros/regras');
    await expect(page.getByRole('region', { name: 'Sugestões' })).toBeVisible();
    await expect(page.getByRole('region', { name: 'Conversar com a IA' })).toHaveCount(0);
  });
});
