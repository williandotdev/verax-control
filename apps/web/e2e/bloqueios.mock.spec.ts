import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Bloqueios do WAF sobre a demonstração (`dev:mock`): a tela, só a leitura das listas de bloqueio que já existem no WAF
 * (o que a automação e o cliente já barram, o local, a operadora e o motivo de cada IP, o filtro por lista, a busca, a
 * conta com a pilha anterior ao modelo 5), e o selo "IP já bloqueado no WAF" no detalhe do alerta. Sem violação de
 * acessibilidade e sem rolagem de lado a 360 px.
 */

/** "Tentativa de desligar a trilha do CloudTrail": o IP de origem está na lista da automação. */
const BLOCKED_ALERT = '018f2c1e-0000-7000-8000-000000001001';
/** "Grupo de segurança liberou a porta 22": o IP de origem não está em lista nenhuma. */
const FREE_ALERT = '018f2c1e-0000-7000-8000-000000001010';

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

test.describe('Bloqueios do WAF (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => {
      window.localStorage.setItem('verax.mock.role', 'analista_cliente');
      window.localStorage.setItem('verax.mock.cases', 'off');
    });
    await skipDemoTour(page);
  });

  test('a tela: só a leitura das listas de bloqueio, com o filtro por lista e a busca', async ({ page }) => {
    await page.goto('/bloqueios');
    await expect(page.getByRole('heading', { level: 1, name: 'Bloqueios' })).toBeVisible();
    const table = page.getByRole('table', { name: 'Valores das listas do WAF' });
    await expect(table).toContainText('198.51.100.23/32');
    await expect(table).toContainText('Bloqueio-Auto');
    await expect(table).toContainText('Automação do cliente');
    await expect(table).toContainText('192.0.2.0/28');
    await expect(table).toContainText('Manual do cliente');
    await expect(table).toContainText('t13d1516h2_8daaf6152771_b186095e22b6');
    // Só as listas de bloqueio, as que estão no WAF agora; sem o bloqueio com aprovação da Verax.
    await expect(table).not.toContainText('Escritorio-Liberado');
    await expect(table).not.toContainText('198.51.100.77/32');
    for (const removed of ['Uso', 'Tipo', 'Origem', 'Situação']) {
      await expect(page.getByLabel(removed, { exact: true })).toHaveCount(0);
    }
    await expect(page.getByRole('region', { name: 'Bloqueios aprovados na Verax' })).toHaveCount(0);
    await expect(page.getByText('verax-control-blocker')).toHaveCount(0);
    // O local, a operadora e o motivo: a lista, o último alerta (com o link) e as barradas pelo log do WAF.
    const manual = table.getByRole('row', { name: /203\.0\.113\.99\/32/ });
    await expect(manual).toContainText('Campinas, São Paulo');
    await expect(manual).toContainText('Provedor Demo Residencial');
    await expect(manual).toContainText('1.240 barradas em 7 dias');
    await expect(table.getByRole('row', { name: /198\.51\.100\.23\/32/ })).toContainText('Pelo menos 18.320');
    await expect(page.getByRole('link', { name: 'IP Geolocation by DB-IP' })).toHaveAttribute(
      'href',
      'https://db-ip.com',
    );
    await manual.getByRole('link', { name: 'Alerta 80250' }).click();
    await expect(page.getByRole('region', { name: 'O que aconteceu' })).toBeVisible();
    await page.goBack();
    // Uma lista só.
    await page.getByLabel('Lista', { exact: true }).selectOption({ label: 'Bloquear-JA4-Auto (1)' });
    await expect(page.getByText('1–1 de 1')).toBeVisible();
    await expect(table).toContainText('t13d1516h2_8daaf6152771_b186095e22b6');
    await expect(table).not.toContainText('198.51.100.23/32');
    await page.getByRole('button', { name: 'Limpar filtros' }).click();
    // A busca pelo começo do endereço.
    await page.getByLabel('IP ou impressão digital').fill('203.0.113');
    await page.getByRole('button', { name: 'Buscar' }).click();
    await expect(table).toContainText('203.0.113.99/32');
    await expect(table).not.toContainText('198.51.100.23/32');
    await expect(page.getByText(/^Conta \d{12}: lida /)).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);
  });

  test('a conta com a pilha anterior ao modelo 5: o aviso de atualizar a pilha', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
    await page.goto('/bloqueios');
    await page.getByLabel('Cliente').selectOption({ label: 'Cliente Demo Beta' });
    await expect(page.getByText('atualize a pilha para ver os bloqueios')).toBeVisible();
    await expect(page.getByText('A pilha precisa ser atualizada')).toBeVisible();
  });

  test('o selo no alerta: o IP já bloqueado no WAF, com a lista e desde quando', async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 900 });
    await page.goto(`/?alerta=${BLOCKED_ALERT}`);
    const badge = page.getByTestId('selo-waf');
    await expect(badge).toContainText('IP já bloqueado no WAF (Bloqueio-Auto) desde');
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(1);
    await badge.getByRole('link').click();
    await expect(page.getByRole('heading', { level: 1, name: 'Bloqueios' })).toBeVisible();
    // A 360 px, a tabela vira uma lista de cartões, com o motivo, sem rolagem de lado.
    const cards = page.getByRole('list', { name: 'Valores das listas do WAF' });
    await expect(cards).toContainText('198.51.100.23/32');
    await expect(cards).toContainText('Ashburn, Virginia');
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
    ).toBeLessThanOrEqual(1);
  });

  test('o alerta de um IP fora das listas não tem selo', async ({ page }) => {
    await page.goto(`/?alerta=${FREE_ALERT}`);
    await expect(page.getByRole('region', { name: 'O que aconteceu' })).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    await expect(page.getByTestId('selo-waf')).toHaveCount(0);
  });
});
