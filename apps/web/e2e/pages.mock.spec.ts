import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * Revisão de UX (T7.12) no navegador, sobre a demonstração (`dev:mock`): toda tela sem violação de acessibilidade
 * (WCAG 2.2 AA, inclusive contraste), sem rolagem horizontal da página no celular (as tabelas rolam por dentro) e
 * com o fluxo de teclado do painel de detalhe.
 */

const AUDIT_ENTRY = '018f2c1e-0000-7000-8000-0000000d0002';
/** O projeto da GCP da demonstração (`account(4, ...)` em mocks/admin.ts). */
const GCP_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0004';
/** A conta do Cloudflare da demonstração (`account(5, ...)`), com o token guardado perto de vencer. */
const CLOUDFLARE_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0005';
const CLOUDFLARE_DIALOG = 'Conta do Cloudflare d0e0000000000000000000000000a1fa';
/** A conta AWS conectada da demonstração (`account(1, ...)`) e a recusada (`account(2, ...)`, `trust_denied`). */
const AWS_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0001';
const AWS_DIALOG = 'Conta AWS 111122223333';
const AWS_REFUSED_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0002';
const AWS_REFUSED_DIALOG = 'Conta AWS 444455556666';
/** O template revisado, no repositório: o painel tem de servir exatamente este arquivo. */
const READER_TEMPLATE = fileURLToPath(
  new URL('../../../infra/cloudformation/verax-control-reader.yaml', import.meta.url),
);

const PAGES: [string, string | RegExp][] = [
  // Detecções (16/11/2026): no lugar da Torre, de Incidentes, de Achados e de Relatórios.
  ['/', 'Detecções'],
  ['/?visao=incidentes', 'Detecções'],
  ['/?analise=regras', 'Detecções'],
  ['/?analise=entidades', 'Detecções'],
  // As análises que saíram das abas (08/12/2026): o endereço antigo cai na lista.
  ['/?analise=mitre', 'Detecções'],
  ['/?analise=resumo', 'Detecções'],
  ['/?analise=resposta', 'Detecções'],
  ['/bloqueios', 'Bloqueios'],
  ['/bloqueios?situacao=removed', 'Bloqueios'],
  ['/postura', 'Postura cloud'],
  ['/correcoes', 'Correções'],
  ['/correcoes?visao=meses', 'Correções'],
  ['/ativos', 'Ativos e identidades'],
  ['/riscos', 'Riscos'],
  ['/riscos?aba=maturidade', 'Riscos'],
  ['/ativos?aba=security-groups', 'Ativos e identidades'],
  ['/acessos', 'Revisão de acessos'],
  ['/cadastros/clientes', 'Clientes'],
  ['/cadastros/usuarios', 'Usuários'],
  ['/cadastros/contas', 'Contas cloud'],
  ['/cadastros/agentes', 'Agentes'],
  ['/cadastros/agentes?sistema=windows', 'Agentes'],
  ['/cadastros/protecao', 'Lista de proteção'],
  ['/cadastros/excecoes', 'Exceções'],
  ['/cadastros/regras', 'Casos de uso'],
  ['/cadastros/plano', 'Plano e uso'],
  ['/cadastros/escalonamento', 'Contato de escalonamento'],
  ['/auditoria', 'Auditoria'],
  ['/alertas-sem-dono', 'Alertas sem dono'],
  ['/minha-conta', 'Minha conta'],
];

async function open(page: Page, path: string, heading: string | RegExp) {
  await page.goto(path);
  await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible();
  // Nada carregando: a análise vê a tela pronta.
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
}

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

test.describe('revisão de UX (modo mock)', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => window.localStorage.setItem('verax.mock.role', 'admin_verax'));
    await skipDemoTour(page);
  });

  // Nos dois temas: o contraste do escuro não é o do claro invertido (tokens escolhidos à mão em cada modo).
  for (const theme of ['light', 'dark'] as const) {
    for (const [path, heading] of PAGES) {
      test(`${path} (${theme === 'light' ? 'claro' : 'escuro'}): sem violação de acessibilidade`, async ({
        page,
      }) => {
        await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
        await open(page, path, heading);
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
        expect(await violations(page)).toEqual([]);
      });
    }
  }

  // Um teste por painel: cada análise de acessibilidade leva alguns segundos, e juntos passavam do tempo de um teste.
  // Abertos pela URL: com o painel modal, o resto da página fica fora da árvore de acessibilidade.
  for (const [path, dialog] of [
    [`/auditoria?registro=${AUDIT_ENTRY}`, 'Comentou alerta'],
    // Projeto GCP de cliente: o comando do sink e o campo da identidade.
    [`/cadastros/contas?conta=${GCP_ACCOUNT}`, 'Projeto da GCP loja-alfa-demo'],
    // Conta do Cloudflare: o link do token, o IP de saída e o cartão do token com o aviso de vencimento.
    [`/cadastros/contas?conta=${CLOUDFLARE_ACCOUNT}`, CLOUDFLARE_DIALOG],
    // Conta AWS conectada: a situação, a pilha, o que a descoberta encontrou, as fontes autorizadas e as fontes de log.
    [`/cadastros/contas?conta=${AWS_ACCOUNT}`, AWS_DIALOG],
  ] as const) {
    test(`painel de detalhe ${path}: sem violação de acessibilidade`, async ({ page }) => {
      await page.goto(path);
      await expect(page.getByRole('dialog', { name: dialog })).toBeVisible();
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
      expect(await violations(page)).toEqual([]);
    });
  }

  test('token do Cloudflare: o campo de senha com erro, a troca e a remoção sem violação de acessibilidade', async ({
    page,
  }) => {
    await page.goto(`/cadastros/contas?conta=${CLOUDFLARE_ACCOUNT}`);
    const sheet = page.getByRole('dialog', { name: CLOUDFLARE_DIALOG });
    const card = sheet.getByRole('group', { name: 'Token de API guardado' });
    await card.getByRole('button', { name: 'Trocar token' }).click();
    const field = card.getByLabel('Token de API do Cloudflare');
    await expect(field).toBeFocused();
    await expect(field).toHaveAttribute('type', 'password');
    await expect(field).toHaveAttribute('autocomplete', 'off');
    // Curto demais: o erro fica ligado ao campo, e o campo zera.
    await field.fill('curto');
    await card.getByRole('button', { name: 'Trocar token' }).click();
    await expect(field).toHaveValue('');
    await expect(field).toHaveAccessibleDescription(/Token do Cloudflare inválido/);
    expect(await violations(page)).toEqual([]);
    // Um token no formato, só de teste: o mock aceita e o cartão volta, com o foco no título.
    await field.fill(`cfat_${'0123456789abcdef'.repeat(3)}`);
    await card.getByRole('button', { name: 'Trocar token' }).click();
    await expect(card.getByText(/guardado no cofre do nó/)).toBeVisible();
    await expect(card.getByText('Token de API guardado')).toBeFocused();
    expect(await violations(page)).toEqual([]);
    await card.getByRole('button', { name: 'Remover token' }).click();
    await expect(card.getByRole('group', { name: 'Confirmação' })).toBeVisible();
    expect(await violations(page)).toEqual([]);
    await card.getByRole('button', { name: 'Confirmar remoção' }).click();
    await expect(sheet.getByLabel('Token de API do Cloudflare')).toBeFocused();
    expect(await violations(page)).toEqual([]);
  });

  test('Conectar AWS: o template baixado é o do repositório, byte a byte, com o nome do arquivo', async ({
    page,
  }) => {
    // A alternativa manual do "Conectar com AWS" (na conta desconectada, em "criar de novo"): o template sem preencher.
    await page.goto(`/cadastros/contas?conta=${AWS_REFUSED_ACCOUNT}`);
    const sheet = page.getByRole('dialog', { name: AWS_REFUSED_DIALOG });
    await sheet.getByText('A pilha foi apagada da conta? Criar de novo').click();
    await sheet.getByText('Alternativa manual (sem o arquivo preenchido)').click();
    const link = sheet.getByRole('link', { name: /Baixar o template/ });
    await expect(link).toHaveAttribute('download', 'verax-control-reader.yaml');
    const [download] = await Promise.all([page.waitForEvent('download'), link.click()]);
    expect(download.suggestedFilename()).toBe('verax-control-reader.yaml');
    const saved = readFileSync(await download.path());
    expect(saved.equals(readFileSync(READER_TEMPLATE))).toBe(true);
  });

  test('Conectar AWS: o erro, a CLI, a verificação pendente e o resultado sem violação de acessibilidade', async ({
    page,
  }) => {
    await page.goto(`/cadastros/contas?conta=${AWS_REFUSED_ACCOUNT}`);
    const sheet = page.getByRole('dialog', { name: AWS_REFUSED_DIALOG });
    const situation = sheet.getByRole('region', { name: 'Situação da conexão' });
    const status = situation.getByRole('status');
    await expect(status).toContainText('Desconectada');
    const checks = sheet.getByRole('region', { name: 'Conferências da conexão' });
    await expect(checks.getByText(/^A AWS recusou a entrada no papel/)).toBeVisible();
    // O caminho para criar a pilha de novo, com o comando da CLI aberto.
    await sheet.getByText('A pilha foi apagada da conta? Criar de novo').click();
    await sheet.getByText('Alternativa manual (sem o arquivo preenchido)').click();
    await expect(sheet.getByText(/^aws cloudformation deploy/)).toBeVisible();
    expect(await violations(page)).toEqual([]);
    // Verificar: pendente (o botão desliga e o estado vem pela região de status), depois o resultado.
    await situation.getByRole('button', { name: 'Verificar conexão' }).click();
    await expect(status).toContainText('ele tenta de novo por até 10 minutos');
    await expect(situation.getByRole('button', { name: 'Verificando…' })).toBeDisabled();
    expect(await violations(page)).toEqual([]);
    await expect(status).toContainText('Desconectada', { timeout: 15_000 });
    await expect(situation.getByRole('button', { name: 'Verificar conexão' })).toBeEnabled();
    expect(await violations(page)).toEqual([]);
  });

  // "Instalar novo agente": o painel com a senha de registro à mostra (o botão alternado) e a aba do Windows, com o
  // script na região rolável.
  test('agentes com a senha de registro à mostra: sem violação de acessibilidade', async ({ page }) => {
    await open(page, '/cadastros/agentes?sistema=windows', 'Agentes');
    await page.getByRole('button', { name: 'Instalar novo agente' }).click();
    const sheet = page.getByRole('dialog', { name: 'Instalar novo agente' });
    await sheet.getByRole('button', { name: 'Mostrar senha' }).click();
    await expect(sheet.getByRole('button', { name: 'Esconder senha' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    await expect(sheet.getByRole('region', { name: 'Script de instalação para Windows' })).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('painel de detalhe da postura: sem violação de acessibilidade', async ({ page }) => {
    await open(page, '/postura?severidade=critical', 'Postura cloud');
    await page.getByRole('button', { name: /Usuário root sem MFA/ }).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  // A produção da demonstração tem o EC2 de us-east-1 negado por uma SCP: o retrato dela é parcial (PR-14').
  for (const theme of ['light', 'dark'] as const) {
    test(`Ativos com coleta parcial (${theme === 'light' ? 'claro' : 'escuro'}): a faixa diz o que ficou de fora, sem violação de acessibilidade`, async ({
      page,
    }) => {
      await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
      await open(page, '/ativos', 'Ativos e identidades');
      const band = page.getByRole('region', { name: 'Coleta parcial' });
      // R-10: numa linha à vista; a lista e o motivo, a um clique.
      await expect(band).toContainText('Coleta parcial: a AWS recusou 2 leituras na conta 111122223333.');
      await band.getByText('Ver quais e como corrigir').click();
      await expect(band).toContainText('Conta 111122223333');
      await expect(band.getByRole('listitem')).toContainText([
        'Instâncias EC2 em us-east-1: a AWS recusou a leitura (UnauthorizedOperation).',
        'Security groups em us-east-1: a AWS recusou a leitura (UnauthorizedOperation).',
      ]);
      // O que foi lido continua nas abas.
      await expect(page.getByRole('tab', { name: /Usuários IAM 9/ })).toBeVisible();
      expect(await violations(page)).toEqual([]);
    });
  }

  // A postura nativa (PR-15'): a produção da demonstração tem o EC2 de us-east-1 negado pela SCP fictícia, então a
  // varredura é parcial e as checagens de EC2 de lá ficam "não lidas"; o catálogo mostra a situação de cada checagem.
  // Nos dois temas, no computador e no celular (a tabela do catálogo rola por dentro).
  for (const theme of ['light', 'dark'] as const) {
    for (const [device, width] of [
      ['computador', 1280],
      ['celular', 360],
    ] as const) {
      test(`Postura com varredura parcial e o catálogo (${theme === 'light' ? 'claro' : 'escuro'}, ${device}): sem violação de acessibilidade`, async ({
        page,
      }) => {
        await page.setViewportSize({ width, height: 800 });
        await page.addInitScript((value) => window.localStorage.setItem('verax.theme', value), theme);
        await open(page, '/postura', 'Postura cloud');
        const band = page.getByRole('region', { name: 'Varredura parcial' });
        // R-10: à vista, que a leitura foi parcial e que o não lido não conta como aprovado; a lista, a um clique.
        await expect(band).toContainText(
          'As checagens que dependem delas ficam fora da nota e não contam como aprovadas.',
        );
        await band.getByText('Ver as 3 leituras e como corrigir').click();
        await expect(band).toContainText('Conta 111122223333');
        await expect(band.getByRole('listitem')).toContainText([
          'Instâncias EC2 em us-east-1: a AWS recusou a leitura (UnauthorizedOperation).',
          'Security groups em us-east-1: a AWS recusou a leitura (UnauthorizedOperation).',
          'Criptografia padrão do EBS em us-east-1: a AWS recusou a leitura (UnauthorizedOperation).',
        ]);
        const catalog = page.getByRole('table', { name: 'Checagens do catálogo na última varredura' });
        await expect(catalog.getByRole('row')).toHaveCount(19);
        await expect(
          catalog.getByRole('row', {
            name: /Nenhum security group aberto para a internet em todas as portas/,
          }),
        ).toContainText('Não lida');
        await expect(page.locator('body')).not.toContainText('Prowler');
        expect(await violations(page)).toEqual([]);
        expect(
          await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
        ).toBeLessThanOrEqual(1);
      });
    }
  }

  // Um cliente novo, sem conta AWS: Postura e Ativos dizem "em breve" (PR-14'). A troca de cliente e a navegação são
  // pelo painel: recarregar a página recomeçaria a demonstração, sem o cliente novo.
  test('cliente sem conta AWS: Postura e Ativos "em breve", sem violação de acessibilidade', async ({
    page,
  }) => {
    await open(page, '/cadastros/clientes', 'Clientes');
    await page.getByRole('button', { name: 'Novo cliente' }).click();
    const sheet = page.getByRole('dialog', { name: 'Novo cliente' });
    await sheet.getByLabel('Nome', { exact: true }).fill('Cliente Novo Delta');
    await sheet.getByLabel(/^CNPJ/).fill('45.723.174/0001-10');
    await sheet.getByLabel('Plano').fill('Essencial');
    await sheet.getByLabel('Nome do contato').fill('Gabriel Lima');
    await sheet.getByLabel('E-mail do contato').fill('gabriel@exemplo.com.br');
    await sheet.getByLabel('Nome do administrador').fill('Helena Prado');
    await sheet.getByLabel('E-mail do administrador').fill('helena@exemplo.com.br');
    await sheet.getByRole('button', { name: 'Cadastrar cliente' }).click();
    await expect(sheet.getByRole('region', { name: 'Senha temporária de Helena Prado' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(sheet).toHaveCount(0);

    await page.getByLabel('Cliente', { exact: true }).selectOption({ label: 'Cliente Novo Delta' });
    const menu = page.getByRole('navigation', { name: 'Menu principal' });
    await menu.getByRole('link', { name: 'Postura cloud' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Postura cloud' })).toBeVisible();
    await expect(page.getByText('Postura de GCP e Cloudflare: em breve')).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);

    await menu.getByRole('link', { name: 'Ativos e identidades' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Ativos e identidades' })).toBeVisible();
    await expect(page.getByText('Ativos de GCP e Cloudflare: em breve')).toBeVisible();
    await expect(page.getByRole('tablist')).toHaveCount(0);
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);
  });

  // A troca da senha temporária só abre para a sessão de primeiro acesso: entra pela senha temporária da demonstração.
  test('/trocar-senha (primeiro acesso): sem violação de acessibilidade', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('E-mail').fill('analista@demo.verax.local');
    await page.getByLabel('Senha', { exact: true }).fill('senha-temporaria-demonstracao');
    await page.getByRole('button', { name: 'Entrar' }).click();
    await expect(page).toHaveURL(/\/trocar-senha$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Troque a senha temporária' })).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('senha temporária de uma conta nova: sem violação de acessibilidade', async ({ page }) => {
    await open(page, '/cadastros/usuarios', 'Usuários');
    await page.getByRole('button', { name: 'Criar usuário' }).click();
    const sheet = page.getByRole('dialog', { name: 'Criar usuário' });
    await sheet.getByLabel('Nome').fill('Bruna Melo');
    await sheet.getByLabel('E-mail').fill('bruna@exemplo.com.br');
    await sheet.getByRole('button', { name: 'Criar usuário' }).click();
    await expect(sheet.getByRole('region', { name: 'Senha temporária de Bruna Melo' })).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('cliente novo com o primeiro administrador: formulário e senha temporária sem violação de acessibilidade', async ({
    page,
  }) => {
    await open(page, '/cadastros/clientes', 'Clientes');
    await page.getByRole('button', { name: 'Novo cliente' }).click();
    const sheet = page.getByRole('dialog', { name: 'Novo cliente' });
    await expect(sheet.getByLabel('E-mail do administrador')).toBeVisible();
    expect(await violations(page)).toEqual([]);
    await sheet.getByLabel('Nome', { exact: true }).fill('Cliente Novo Gama');
    await sheet.getByLabel(/^CNPJ/).fill('45.723.174/0001-10');
    await sheet.getByLabel('Plano').fill('Postura');
    await sheet.getByLabel('Nome do contato').fill('Gabriel Lima');
    await sheet.getByLabel('E-mail do contato').fill('gabriel@exemplo.com.br');
    await sheet.getByLabel('Nome do administrador').fill('Helena Prado');
    await sheet.getByLabel('E-mail do administrador').fill('helena@exemplo.com.br');
    await sheet.getByRole('button', { name: 'Cadastrar cliente' }).click();
    await expect(sheet.getByRole('region', { name: 'Senha temporária de Helena Prado' })).toBeVisible();
    expect(await violations(page)).toEqual([]);
  });

  test('teclado: o detalhe abre com Enter, fecha com Esc e o foco volta para o alerta', async ({ page }) => {
    // Na tela estreita, o detalhe da tela Detecções é a gaveta (o diálogo); na larga, fica ao lado (deteccoes.mock.spec).
    await page.setViewportSize({ width: 1024, height: 800 });
    await open(page, '/?visao=alertas&severidade=critical', 'Detecções');
    const finding = page.getByRole('button', {
      name: 'Abrir o alerta: Tentativa de desligar a trilha do CloudTrail',
    });
    await finding.focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    // O foco fica preso no painel.
    await expect(dialog.locator(':focus')).toHaveCount(1);
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(finding).toBeFocused();
  });

  test('celular: nenhuma tela rola na horizontal', async ({ page }) => {
    // Percorre todas as telas num teste só: o tempo cresce com a lista (cerca de 2 s por tela).
    test.setTimeout(PAGES.length * 5_000);
    await page.setViewportSize({ width: 360, height: 800 });
    const overflowing: string[] = [];
    for (const [path, heading] of PAGES) {
      await open(page, path, heading);
      // A falha diz qual elemento passa da tela (fora dos quadros que rolam por dentro): as fontes do Linux do CI
      // são mais largas que as de outras máquinas, e só o nome do elemento permite corrigir sem adivinhar.
      const problem = await page.evaluate(() => {
        const extra = document.documentElement.scrollWidth - window.innerWidth;
        if (extra <= 1) return null;
        const scrollsInside = (element: Element) => {
          for (
            let parent = element.parentElement;
            parent && parent !== document.body;
            parent = parent.parentElement
          ) {
            if (['auto', 'scroll', 'hidden', 'clip'].includes(getComputedStyle(parent).overflowX))
              return true;
          }
          return false;
        };
        const culprits = Array.from(document.body.querySelectorAll('*'))
          .filter((element) => element.getBoundingClientRect().right > window.innerWidth + 1)
          .filter((element) => !scrollsInside(element))
          .slice(-3)
          .map(
            (element) => `<${element.tagName.toLowerCase()} class="${element.getAttribute('class') ?? ''}">`,
          );
        return `${extra}px (${culprits.join(', ')})`;
      });
      if (problem) overflowing.push(`${path}: ${problem}`);
    }
    expect(overflowing).toEqual([]);
  });
});
