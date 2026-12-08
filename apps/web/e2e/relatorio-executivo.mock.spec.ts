import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Relatório executivo (08/12/2026) na demonstração: a tela (acessível nos dois temas e sem rolagem de lado no celular) e
 * o PDF da reunião, no formato dos slides do playbook (16:9, 960 x 540 pt), uma seção por página. Com
 * `EXECUTIVE_PDF_DIR`, guarda os PDFs de exemplo nessa pasta (fora do repositório).
 */

async function open(page: Page, path: string) {
  await page.goto(path);
  await expect(page.getByRole('heading', { level: 1, name: 'Relatório executivo' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Resumo em números' })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  // O botão só habilita com as seções das outras rotas (correções, prazo dos críticos, load balancer, maturidade e riscos,
  // revisão de acessos) já respondidas.
  await expect(page.getByRole('button', { name: 'Exportar PDF' })).toBeEnabled();
}

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

/** As páginas de um PDF e o tamanho de cada uma (o `MediaBox`, em pontos). */
function pdfPages(pdf: Buffer): { count: number; boxes: string[] } {
  const text = pdf.toString('latin1');
  const count = text.match(/\/Type\s*\/Page(?![s\w])/g)?.length ?? 0;
  const boxes = [...text.matchAll(/\/MediaBox\s*\[\s*([\d.\s]+)\]/g)].map((match) =>
    (match[1] ?? '')
      .trim()
      .split(/\s+/)
      .map((value) => Math.round(Number(value)))
      .join(' '),
  );
  return { count, boxes };
}

test.describe('relatório executivo (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await skipDemoTour(page);
  });

  for (const theme of ['light', 'dark'] as const) {
    test(`a tela (${theme === 'light' ? 'claro' : 'escuro'}): sem violação de acessibilidade`, async ({
      page,
    }) => {
      await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
      await open(page, '/relatorio-executivo');
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      expect(await violations(page)).toEqual([]);
    });
  }

  test('no celular (360 px), sem rolagem de lado', async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 780 });
    await open(page, '/relatorio-executivo?tipo=semanal');
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
  });

  test('o padrão é o último mês fechado; o seletor troca para a semana', async ({ page }) => {
    await open(page, '/relatorio-executivo');
    const period = page.getByRole('combobox', { name: 'Período', exact: true });
    await expect(period).toHaveValue(/^\d{4}-\d{2}-01$/);
    await page.getByRole('combobox', { name: 'Tipo', exact: true }).selectOption('semanal');
    await expect(page).toHaveURL(/tipo=semanal/);
    await expect(
      page
        .locator('main')
        .getByText(/^Semana de /)
        .first(),
    ).toBeVisible();
  });

  for (const [kind, path] of [
    ['mensal', '/relatorio-executivo'],
    ['semanal', '/relatorio-executivo?tipo=semanal'],
  ] as const) {
    test(`o PDF ${kind}: slides 16:9, a capa e uma página por seção`, async ({ page }) => {
      await open(page, path);
      await page.evaluate(() => document.fonts.ready);
      const sections = await page.locator('.exec-doc .exec-page').count();
      expect(sections).toBeGreaterThanOrEqual(3);
      if (kind === 'mensal') {
        // As seções das outras rotas aparecem na tela sempre que a rota existe (o PDF só leva as que têm dado no
        // período: o prazo dos críticos depende de quando os críticos da demonstração caem nele).
        for (const name of [
          'Plano de correções',
          'Riscos aceitos',
          'Prazo dos críticos',
          'Maturidade e mapa de riscos',
          'Revisão de acessos',
        ]) {
          await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
        }
        // O Resumo e a Resposta a incidentes que eram abas de Detecções e o load balancer em gráficos (os top 10), sem
        // tabela no load balancer.
        for (const name of ['Resposta a incidentes', 'Load balancer']) {
          await expect(page.getByRole('heading', { name, exact: true })).toBeVisible();
        }
        for (const name of [
          /fontes com mais alertas$/,
          'Por severidade',
          /endereços com mais requisições$/,
          /rotas mais pedidas$/,
        ]) {
          await expect(page.getByRole('figure', { name })).toBeVisible();
        }
        await expect(
          page
            .getByRole('table', { name: /^Incidentes abertos no período/ })
            .getByRole('columnheader', { name: 'Resolvido em' }),
        ).toBeVisible();
        const balancer = page.locator('[aria-labelledby="executivo-load-balancer"]');
        await expect(balancer).toHaveCount(1);
        await expect(balancer.locator('table')).toHaveCount(0);
        const labels = (await page.locator('.exec-doc .exec-label').allTextContents()).join(' | ');
        for (const label of [
          'Alertas',
          'Resposta a incidentes',
          'Load balancer',
          'Load balancer · rotas',
          'Plano de correções',
          'Riscos aceitos',
          'Maturidade',
          'Mapa de riscos',
        ]) {
          expect(labels).toContain(label);
        }
      }
      // Na folha de impressão: o corpo de cada página começa abaixo do título (corpo alto demais subia por cima dele) e
      // nenhum número grande passa da largura do cartão.
      await page.emulateMedia({ media: 'print' });
      const problems = await page.evaluate(() =>
        [...document.querySelectorAll('.exec-doc .exec-page')].flatMap((sheet, index) => {
          const found: string[] = [];
          const head = sheet.querySelector('.exec-subtitle') ?? sheet.querySelector('.exec-title');
          const first = sheet.querySelector('.exec-body > :first-child');
          if (head && first && first.getBoundingClientRect().top < head.getBoundingClientRect().bottom) {
            found.push(`página ${index + 1}: o corpo cobre o título`);
          }
          for (const number of sheet.querySelectorAll<HTMLElement>('.exec-number')) {
            if (number.scrollWidth > number.clientWidth + 1) {
              found.push(`página ${index + 1}: "${number.textContent ?? ''}" passa do cartão`);
            }
          }
          return found;
        }),
      );
      // `null` desliga a emulação: com 'screen', o page.pdf() usaria a folha da tela.
      await page.emulateMedia({ media: null });
      expect(problems).toEqual([]);
      const pdf = await page.pdf({ preferCSSPageSize: true, printBackground: true });
      const { count, boxes } = pdfPages(pdf);
      expect(count).toBe(sections);
      expect(new Set(boxes)).toEqual(new Set(['0 0 960 540']));
      const folder = process.env['EXECUTIVE_PDF_DIR'];
      if (folder) {
        mkdirSync(folder, { recursive: true });
        writeFileSync(join(folder, `relatorio-exemplo-${kind}.pdf`), pdf);
      }
    });
  }

  test('o botão "Exportar PDF" abre a impressão com o nome do arquivo no título', async ({ page }) => {
    await open(page, '/relatorio-executivo');
    await page.evaluate(() => {
      (window as unknown as { printedAs: string | null }).printedAs = null;
      window.print = () => {
        (window as unknown as { printedAs: string }).printedAs = document.title;
      };
    });
    await page.getByRole('button', { name: 'Exportar PDF' }).click();
    const title = await page.evaluate(() => (window as unknown as { printedAs: string | null }).printedAs);
    expect(title).toMatch(/^Relatorio-Verax-\d{4}-\d{2}$/);
  });
});
