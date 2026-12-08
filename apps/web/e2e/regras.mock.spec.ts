import { expect, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Casos de uso na demonstração (`dev:mock`): o padrão Verax (o catálogo do repositório, com a situação na Alfa), as regras
 * e as listas fictícias da Alfa (`src/mocks/detection-rules-handlers.ts`) e as sugestões. A equipe da Verax cadastra; o
 * administrador do cliente lê e pede à Verax.
 */

test.describe('casos de uso (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  test('a equipe da Verax vê o padrão, as regras, as listas e as sugestões', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
    await page.goto('/cadastros/regras');
    await expect(page.getByRole('heading', { level: 1, name: 'Casos de uso' })).toBeVisible();
    const standard = page.getByRole('table', { name: 'Casos de uso do padrão Verax' });
    // Com a fonte coletando, o caso está ativo; a homologação vai à parte (o catálogo ainda está todo em teste).
    const guardduty = standard.getByRole('row', { name: /Ameaças detectadas pelo GuardDuty/ });
    await expect(guardduty).toContainText('Ativo');
    await expect(guardduty).toContainText('Em teste');
    await expect(
      standard.getByRole('row', { name: /Vulnerabilidades apontadas pelo Inspector/ }),
    ).toContainText('Precisa de fonte');
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await expect(rules.getByText('Força bruta no login')).toBeVisible();
    await expect(rules.getByText(/^\/api\/checkout/)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Nova regra' })).toBeVisible();
    const lists = page.getByRole('table', { name: 'Listas das regras do cliente' });
    await lists.getByRole('button', { name: 'IOCs do incidente de novembro' }).click();
    const sheet = page.getByRole('dialog', { name: 'IOCs do incidente de novembro' });
    await expect(sheet.getByText('203.0.113.77/32')).toBeVisible();
    await expect(sheet.getByRole('button', { name: 'Incluir' })).toBeVisible();
    await page.keyboard.press('Escape');
    const suggestions = page.getByRole('region', { name: 'Sugestões' });
    await expect(suggestions.getByText('Limite próprio na rota de login /minha-conta/entrar')).toBeVisible();
    await expect(suggestions.getByText(/Homologar \d+ casos de uso em teste/)).toBeVisible();
    // A rota vista pelo motor vem mascarada: a regra sugerida leva * no lugar do marcador.
    await suggestions
      .getByRole('listitem')
      .filter({ hasText: '/api/v2/lojas/{num}/entrar' })
      .getByRole('button', { name: 'Criar regra' })
      .click();
    await expect(
      page.getByRole('dialog', { name: 'Nova regra' }).getByLabel('Rota', { exact: false }),
    ).toHaveValue('/api/v2/lojas/*/entrar');
  });

  test('o administrador do cliente só lê as regras e pede à Verax o que falta', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/cadastros/regras');
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await expect(rules.getByText('Endereços do incidente de novembro')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Nova regra' })).toHaveCount(0);
    const suggestion = page
      .getByRole('region', { name: 'Sugestões' })
      .getByRole('listitem')
      .filter({ hasText: 'Ligar Inspector' });
    await suggestion.getByRole('button', { name: 'Pedir à Verax' }).click();
    await expect(suggestion.getByText(/Pedido à Verax/)).toBeVisible();
  });

  test('a faixa do MITRE de Detecções mostra a cobertura das regras, à parte dos alertas', async ({
    page,
  }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    // A faixa (a terceira da tela, 08/12/2026) começa aberta no computador.
    await page.goto('/');
    await expect(
      page.getByRole('heading', { name: 'Cobertura: o que as regras sabem detectar' }),
    ).toBeVisible();
    const table = page.getByRole('table', { name: 'Cobertura de detecção por tática do MITRE ATT&CK' });
    await expect(table.getByRole('row')).toHaveCount(15);
    // A regra exclusiva de força bruta no login (T1110.003) cai em Acesso a credenciais.
    await expect(table.getByRole('row', { name: /Acesso a credenciais/ })).toContainText('T1110.003');
  });
});
