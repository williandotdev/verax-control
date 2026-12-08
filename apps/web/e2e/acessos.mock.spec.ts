import AxeBuilder from '@axe-core/playwright';
import { expect, type Locator, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Revisão trimestral dos acessos privilegiados na demonstração (`dev:mock`): o administrador do cliente decide cada
 * identidade da revisão em andamento ("manter" com justificativa, "remover") e conclui; a equipe da Verax acompanha só
 * leitura. Sem violação de acessibilidade (WCAG 2.2 AA), nos dois temas, no computador e no celular (360 px, sem
 * rolagem de lado).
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

const THEMES = ['light', 'dark'] as const;
const DEVICES = [
  ['computador', 1280],
  ['celular', 360],
] as const;
const themeName = (theme: (typeof THEMES)[number]) => (theme === 'light' ? 'claro' : 'escuro');

/** As identidades ainda pendentes na revisão em andamento da demonstração. */
const PENDING = [
  'Root da conta 111111111111',
  'ana.souza',
  'Operacao',
  'Membro 3f2c9a7e',
  'Carla Mendes',
  'Rafael Lima',
];

async function decide(page: Page, label: string, action: 'Manter' | 'Remover', note?: string) {
  await page.getByRole('button', { name: `${action} ${label}`, exact: true }).click();
  const dialog: Locator = page.getByRole('dialog', {
    name: action === 'Manter' ? 'Manter o acesso' : 'Remover o acesso',
  });
  await expect(dialog).toBeVisible();
  if (note !== undefined)
    await dialog.getByLabel(action === 'Manter' ? 'Justificativa' : 'Nota (opcional)').fill(note);
  await dialog.getByRole('button', { name: action === 'Manter' ? 'Manter' : 'Marcar para remover' }).click();
  await expect(dialog).toBeHidden();
}

test.describe('revisão de acessos (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await skipDemoTour(page);
  });

  for (const theme of THEMES) {
    for (const [device, width] of DEVICES) {
      test(`administrador do cliente decide e conclui (${themeName(theme)}, ${device})`, async ({ page }) => {
        // Nove decisões e quatro análises de acessibilidade: passa dos 30 s padrão.
        test.slow();
        await page.setViewportSize({ width, height: 900 });
        await page.addInitScript((value) => {
          window.localStorage.setItem('verax.mock.role', 'admin_cliente');
          window.localStorage.setItem('verax.theme', value);
        }, theme);
        await page.goto('/acessos');
        await expect(page.getByRole('heading', { level: 1, name: 'Revisão de acessos' })).toBeVisible();
        await expect(page.getByText('Revisão vencida', { exact: true })).toBeVisible();
        await expect(page.getByText('3 de 9 decididas')).toBeVisible();
        await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
        expect(await violations(page)).toEqual([]);
        expect(await overflow(page)).toBeLessThanOrEqual(1);

        // "Manter" pede a justificativa: sem ela, o botão fica desligado.
        await page.getByRole('button', { name: `Manter ${PENDING[0]}`, exact: true }).click();
        const keep = page.getByRole('dialog', { name: 'Manter o acesso' });
        await expect(keep.getByRole('button', { name: 'Manter' })).toBeDisabled();
        expect(await violations(page)).toEqual([]);
        await keep.getByLabel('Justificativa').fill('Só com MFA físico, guardado no cofre.');
        await keep.getByRole('button', { name: 'Manter' }).click();
        await expect(keep).toBeHidden();
        await expect(page.getByText('4 de 9 decididas')).toBeVisible();

        for (const label of PENDING.slice(1, 4)) await decide(page, label, 'Remover');
        await decide(page, PENDING[4] ?? '', 'Manter', 'Responsável pela segurança.');
        await decide(page, PENDING[5] ?? '', 'Remover', 'Saiu da equipe.');
        await expect(page.getByText('9 de 9 decididas')).toBeVisible();

        await page.getByRole('button', { name: 'Concluir revisão' }).click();
        const confirm = page.getByRole('dialog', { name: 'Concluir a revisão' });
        await expect(confirm).toContainText('4 identidades mantidas e 5 marcadas para remover');
        await confirm.getByRole('button', { name: 'Concluir revisão' }).click();
        await expect(page.getByRole('status').filter({ hasText: 'Revisão concluída.' })).toBeVisible();
        await expect(page.getByText('Em dia', { exact: true })).toBeVisible();
        await expect(page.getByRole('button', { name: 'Iniciar revisão' })).toBeVisible();
        expect(await violations(page)).toEqual([]);
        expect(await overflow(page)).toBeLessThanOrEqual(1);
      });
    }
  }

  for (const theme of THEMES) {
    test(`a equipe da Verax acompanha só leitura (${themeName(theme)})`, async ({ page }) => {
      test.slow();
      await page.addInitScript((value) => {
        window.localStorage.setItem('verax.mock.role', 'admin_verax');
        window.localStorage.setItem('verax.theme', value);
      }, theme);
      await page.goto('/acessos');
      await expect(page.getByRole('heading', { level: 1, name: 'Revisão de acessos' })).toBeVisible();
      await expect(
        page.getByText('A Verax acompanha; quem decide é o administrador do cliente.'),
      ).toBeVisible();
      await expect(page.getByText('3 de 9 decididas')).toBeVisible();
      await expect(page.getByRole('button', { name: /^Manter / })).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Concluir revisão' })).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Iniciar revisão' })).toHaveCount(0);
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
      expect(await violations(page)).toEqual([]);

      // A revisão concluída, aberta do histórico, também só leitura.
      await page.getByRole('button', { name: /^Revisão de / }).click();
      const sheet = page.getByRole('dialog', { name: /^Revisão de / });
      await expect(sheet.getByText('estagiario-2025', { exact: true })).toBeVisible();
      await expect(sheet.getByRole('button', { name: /^Remover / })).toHaveCount(0);
      expect(await violations(page)).toEqual([]);
    });
  }

  test('a revisão no celular: as identidades em cartões, sem rolagem de lado', async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 900 });
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/acessos');
    await expect(page.getByRole('list', { name: 'Identidades da revisão em andamento' })).toContainText(
      'arn:aws:iam::222222222222:role/AdminLegado',
    );
    expect(await overflow(page)).toBeLessThanOrEqual(1);
  });
});
