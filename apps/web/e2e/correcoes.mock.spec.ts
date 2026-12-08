import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Correções sobre a demonstração (`dev:mock`): a lista com as atrasadas, os 12 meses, o risco aceito, o analista
 * atualizando a correção dele e a Verax criando uma. Sem violação de acessibilidade nos dois temas e sem rolagem de lado
 * a 360 px.
 */

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

const overflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

async function useRole(page: Page, role: string, theme: 'light' | 'dark' = 'light') {
  await page.addInitScript(
    ([value, scheme]) => {
      window.localStorage.setItem('verax.mock.role', value);
      window.localStorage.setItem('verax.theme', scheme);
    },
    [role, theme] as const,
  );
}

test.describe('Correções (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  for (const theme of ['light', 'dark'] as const) {
    for (const [device, width] of [
      ['computador', 1280],
      ['celular', 360],
    ] as const) {
      test(`a lista, os 12 meses e o risco aceito (${theme === 'light' ? 'claro' : 'escuro'}, ${device})`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: 900 });
        await useRole(page, 'admin_cliente', theme);
        await page.goto('/correcoes');
        await expect(page.getByRole('heading', { level: 1, name: 'Correções' })).toBeVisible();
        await expect(page.getByText('Ativar o MFA da conta root')).toBeVisible();
        await expect(page.getByText('Atrasada', { exact: true }).first()).toBeVisible();
        await expect(page.getByText(/^Aceito até \d\d\/\d\d\/\d{4}$/)).toBeVisible();
        await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
        expect(await violations(page)).toEqual([]);
        expect(await overflow(page)).toBeLessThanOrEqual(1);

        await page.getByRole('link', { name: '12 meses' }).click();
        await expect(page.getByRole('heading', { level: 2, name: /de 20\d\d$/ })).toHaveCount(12);
        await expect(page.getByText('Ligar o GuardDuty em todas as regiões')).toBeVisible();
        expect(await violations(page)).toEqual([]);
        expect(await overflow(page)).toBeLessThanOrEqual(1);
      });
    }
  }

  test('o analista filtra as dele e marca uma como em andamento; o histórico registra', async ({ page }) => {
    await useRole(page, 'analista_cliente');
    await page.goto('/correcoes');
    await page.getByLabel('Responsável').selectOption({ label: 'Só as minhas' });
    const table = page.getByRole('table', { name: 'Correções' });
    await expect(table).toContainText('Bloquear o acesso público ao bucket do site');
    await expect(table).not.toContainText('Fechar a porta 22 para a internet');
    await table.getByRole('button', { name: /Bloquear o acesso público ao bucket do site/ }).click();
    const detail = page.getByRole('dialog', { name: 'Correção' });
    await detail.getByLabel('Status').selectOption({ label: 'Em andamento' });
    await expect(detail.getByText('Status: A fazer → Em andamento')).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('a Verax cria uma correção manual e ela entra no mês do prazo', async ({ page }) => {
    await useRole(page, 'admin_verax');
    await page.goto('/correcoes');
    await page.getByRole('button', { name: 'Nova correção' }).click();
    const form = page.getByRole('dialog', { name: 'Nova correção' });
    await form.getByLabel('Título').fill('Revisar o acesso do fornecedor');
    await form.getByLabel('Prioridade').selectOption({ label: 'Média' });
    await form.getByRole('button', { name: 'Criar correção' }).click();
    const detail = page.getByRole('dialog', { name: 'Correção' });
    await expect(detail.getByText('Criou a correção.')).toBeVisible();
    await expect(detail.getByText('Revisar o acesso do fornecedor')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('table', { name: 'Correções' })).toContainText(
      'Revisar o acesso do fornecedor',
    );
  });

  test('no achado da postura, o admin do cliente aceita o risco e ele sai das pendências', async ({
    page,
  }) => {
    await useRole(page, 'admin_cliente');
    await page.goto('/postura?severidade=critical');
    await page.getByRole('button', { name: /Usuário root sem MFA/ }).click();
    const detail = page.getByRole('dialog');
    await expect(detail.getByRole('link', { name: 'Ativar o MFA da conta root' })).toBeVisible();
    await expect(detail.getByRole('button', { name: 'Criar correção' })).toHaveCount(0);
    await detail.getByRole('button', { name: 'Aceitar risco' }).click();
    await detail.getByLabel('Justificativa').fill('Conta de testes sem dado de cliente.');
    await detail.getByLabel('Validade').selectOption({ label: '3 meses' });
    expect(await violations(page)).toEqual([]);
    await detail.getByRole('button', { name: 'Aceitar o risco' }).click();
    await expect(detail.getByText(/^Aceito até \d\d\/\d\d\/\d{4}$/)).toBeVisible();
    await expect(detail.getByRole('button', { name: 'Revogar o aceite' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByText(/riscos? aceitos?\./).first()).toBeVisible();
  });

  test('a Verax cria a correção a partir do achado da postura e do incidente', async ({ page }) => {
    await useRole(page, 'admin_verax');
    await page.goto('/postura?severidade=critical');
    await page.getByRole('button', { name: /Usuário root sem MFA/ }).click();
    const detail = page.getByRole('dialog');
    await expect(detail.getByRole('button', { name: 'Aceitar risco' })).toHaveCount(0);
    await detail.getByRole('button', { name: 'Criar correção' }).click();
    await detail.getByLabel('Título').fill('Guardar a chave física da root no cofre');
    await detail.getByRole('button', { name: 'Criar correção' }).click();
    await expect(detail.getByText('Correção criada. Ela aparece em Correções.')).toBeVisible();
    await expect(detail.getByRole('link', { name: 'Guardar a chave física da root no cofre' })).toBeVisible();
    expect(await violations(page)).toEqual([]);

    // O incidente da chave exposta da demonstração já tem uma correção ligada.
    await page.goto('/?incidente=018f2c1e-0000-7000-8000-0000000a0001');
    const incident = page.getByRole('dialog');
    await expect(incident.getByRole('link', { name: 'Trocar a chave de acesso exposta' })).toBeVisible();
    await incident.getByRole('button', { name: 'Criar correção' }).click();
    await incident.getByRole('button', { name: 'Criar correção' }).click();
    await expect(incident.getByText('Correção criada. Ela aparece em Correções.')).toBeVisible();
  });

  test('leitura vê tudo e não muda nada', async ({ page }) => {
    await useRole(page, 'leitura');
    await page.goto('/correcoes');
    await expect(page.getByRole('button', { name: 'Nova correção' })).toHaveCount(0);
    await page
      .getByRole('table', { name: 'Correções' })
      .getByRole('button', { name: /Ativar o MFA da conta root/ })
      .click();
    const detail = page.getByRole('dialog', { name: 'Correção' });
    await expect(detail.getByText('Histórico')).toBeVisible();
    await expect(detail.getByLabel('Status')).toHaveCount(0);
  });
});
