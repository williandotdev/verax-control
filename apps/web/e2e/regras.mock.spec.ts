import { expect, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Casos de uso na demonstração (`dev:mock`): o padrão Verax (o catálogo do repositório, com a situação na Alfa), as regras
 * e as listas fictícias da Alfa (`src/mocks/detection-rules-handlers.ts`), os parâmetros do caso de uso de login
 * (`src/mocks/detection-tunings-handlers.ts`) e as sugestões. Desde 08/12/2026, a equipe da Verax e o administrador do
 * cliente implementam (o "Implementar" no lugar do "Pedir à Verax"), e tudo fica editável.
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
      .getByRole('button', { name: 'Implementar' })
      .click();
    await expect(
      page.getByRole('dialog', { name: 'Nova regra' }).getByLabel('Rota', { exact: false }),
    ).toHaveValue('/api/v2/lojas/*/entrar');
  });

  test('o administrador do cliente implementa os parâmetros do login, edita e desliga', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/cadastros/regras');
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await expect(rules.getByText('Endereços do incidente de novembro')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Nova regra' })).toBeVisible();
    const suggestions = page.getByRole('region', { name: 'Sugestões' });
    await expect(suggestions.getByText(/Pedir à Verax/)).toHaveCount(0);
    await expect(
      suggestions
        .getByRole('listitem')
        .filter({ hasText: 'Ligar Inspector' })
        .getByRole('link', { name: 'Implementar' }),
    ).toHaveAttribute('href', '/cadastros/contas');
    await suggestions
      .getByRole('listitem')
      .filter({ hasText: 'Ajustar “Força bruta e adivinhação de senha” a este cliente' })
      .getByRole('button', { name: 'Implementar' })
      .click();
    const sheet = page.getByRole('dialog', { name: 'Força bruta e adivinhação de senha' });
    const success = sheet.getByRole('group', { name: 'Falhas de login seguidas de sucesso' });
    await expect(success.getByLabel('Falhas antes do sucesso', { exact: false })).toHaveValue('10');
    await success.getByLabel('Falhas antes do sucesso', { exact: false }).fill('5');
    await success.getByLabel('Janela das falhas (minutos)', { exact: false }).fill('30');
    await expect(
      success.getByText(/erra o login 5 vezes na mesma rota em até 30 min e depois entra/),
    ).toBeVisible();
    await sheet.getByRole('button', { name: 'Implementar' }).click();
    await expect(sheet).toBeHidden();
    const tuned = page.getByRole('list', { name: 'Casos de uso ajustados' });
    await expect(tuned.getByText('Ajustado neste cliente')).toBeVisible();
    await expect(tuned.getByText(/erra o login 5 vezes/)).toBeVisible();
    await tuned.getByRole('button', { name: 'Editar' }).click();
    await page
      .getByRole('dialog', { name: 'Força bruta e adivinhação de senha' })
      .getByRole('button', { name: 'Desligar ajuste' })
      .click();
    await expect(tuned.getByText('Ajuste desligado: vale o padrão')).toBeVisible();
    await expect(tuned.getByText(/erra o login 10 vezes/)).toBeVisible();
  });

  test('a regra exclusiva se edita pelo detalhe', async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_cliente'));
    await page.goto('/cadastros/regras');
    const rules = page.getByRole('table', { name: 'Regras de detecção do cliente' });
    await rules.getByRole('button', { name: 'Checkout em excesso' }).click();
    await page
      .getByRole('dialog', { name: 'Checkout em excesso' })
      .getByRole('button', { name: 'Editar' })
      .click();
    const sheet = page.getByRole('dialog', { name: 'Editar: Checkout em excesso' });
    await sheet.getByLabel('Nome').fill('Checkout em excesso (ajustada)');
    await sheet.getByRole('button', { name: 'Salvar' }).click();
    // Salvo, volta ao detalhe da regra, já com o nome novo.
    await expect(page.getByRole('dialog', { name: 'Checkout em excesso (ajustada)' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(rules.getByRole('button', { name: 'Checkout em excesso (ajustada)' })).toBeVisible();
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
    // A tabela da cobertura começa fechada (10/12/2026): abre pelo trecho "Ver a cobertura".
    const table = page.getByRole('table', { name: 'Cobertura de detecção por tática do MITRE ATT&CK' });
    await expect(table).toBeHidden();
    await page.getByText(/^Ver a cobertura \(\d+ de 14 táticas cobertas\)$/).click();
    await expect(table.getByRole('row')).toHaveCount(15);
    // A regra exclusiva de força bruta no login (T1110.003) cai em Acesso a credenciais.
    await expect(table.getByRole('row', { name: /Acesso a credenciais/ })).toContainText('T1110.003');
  });
});
