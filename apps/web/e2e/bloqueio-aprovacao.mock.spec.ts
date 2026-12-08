import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * O bloqueio de IP no WAF com aprovação sobre a demonstração (`dev:mock`, que mostra o recurso ligado no servidor): o
 * botão "Bloquear IP" no alerta (as travas, o prazo, o degrau e a confirmação); o IP que já está numa lista do cliente
 * não tem botão; o analista não aprova. A tela Bloqueios ficou só com a leitura do WAF (08/12/2026): nada do bloqueio
 * com aprovação aparece nela.
 */

/** "Grupo de segurança liberou a porta 22": o IP de origem não está em lista nenhuma. */
const FREE_ALERT = '018f2c1e-0000-7000-8000-000000001010';
/** "Tentativa de desligar a trilha do CloudTrail": o IP de origem está na lista da automação do cliente. */
const BLOCKED_ALERT = '018f2c1e-0000-7000-8000-000000001001';

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

function asRole(page: Page, role: string) {
  return page.addInitScript((value) => {
    window.localStorage.setItem('verax.mock.role', value);
    window.localStorage.setItem('verax.mock.cases', 'off');
  }, role);
}

test.describe('Bloqueio no WAF com aprovação (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  test('aprovar no alerta: as travas, o prazo, o degrau e a confirmação', async ({ page }) => {
    await asRole(page, 'admin_cliente');
    await page.goto(`/?alerta=${FREE_ALERT}`);
    const action = page.getByTestId('bloqueio-waf');
    await action.getByRole('button', { name: 'Bloquear IP' }).click();
    // A confirmação abre por cima da janela do detalhe do alerta (as duas são diálogos).
    const dialog = page.getByRole('dialog', { name: /^Bloquear .+ no WAF$/ });
    await expect(dialog).toContainText('por 15 minutos');
    await expect(dialog.getByRole('list', { name: 'Travas do bloqueio' })).toContainText(
      'Fora das listas de liberação do cliente',
    );
    await expect(dialog).toContainText('Degrau atual na api-loja-acl: Contar');
    expect(await violations(page)).toEqual([]);
    await dialog.getByRole('button', { name: 'Aprovar o bloqueio' }).click();
    await expect(dialog).toBeHidden();
    await expect(action).toContainText('Já está na lista da Verax.');
  });

  test('a tela Bloqueios é só leitura: nada do bloqueio com aprovação', async ({ page }) => {
    await asRole(page, 'admin_cliente');
    await page.goto('/bloqueios');
    await expect(page.getByRole('table', { name: 'Valores das listas do WAF' })).toContainText(
      '198.51.100.23/32',
    );
    await expect(page.getByRole('region', { name: 'Bloqueios aprovados na Verax' })).toHaveCount(0);
    await expect(page.getByText('Como ligar o bloqueio com aprovação')).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Desfazer|Ligar para este cliente/ })).toHaveCount(0);
  });

  test('o IP que já está numa lista do cliente: o botão mostra a lista e não age', async ({ page }) => {
    await asRole(page, 'admin_cliente');
    await page.goto(`/?alerta=${BLOCKED_ALERT}`);
    const action = page.getByTestId('bloqueio-waf');
    await expect(action).toContainText('Já bloqueado por Bloqueio-Auto');
    await expect(action.getByRole('button', { name: 'Bloquear IP' })).toHaveCount(0);
  });

  test('o analista vê o botão desligado: só o administrador aprova', async ({ page }) => {
    await asRole(page, 'analista_cliente');
    await page.goto(`/?alerta=${FREE_ALERT}`);
    const action = page.getByTestId('bloqueio-waf');
    await expect(action.getByRole('button', { name: 'Bloquear IP' })).toBeDisabled();
    await expect(action).toContainText('Só o administrador aprova um bloqueio.');
  });
});
