import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import { expect, type Locator, type Page, test } from '@playwright/test';
import { skipDemoTour } from './demo-tour';

/**
 * O onboarding self-service da AWS no navegador, sobre a demonstração (`dev:mock`): do cadastro da conta (só o ID e a
 * região) ao "Conectar com AWS" (o arquivo preenchido baixado e o CloudFormation aberto em outra aba), a espera pela
 * pilha, a descoberta com a leitura por padrão (o "Ler", o "Remover da leitura" e o "Voltar a ler") e a coleta. A tela
 * só anda quando a API simulada anda: o teste não clica em nada para "avançar". Sem violação de acessibilidade (WCAG
 * 2.2 AA, inclusive contraste) em cada passo, nos dois temas, e sem rolagem horizontal da página no celular.
 */

/** O template revisado, no repositório: o arquivo baixado só pode diferir dele nas linhas `Default:`. */
const READER_TEMPLATE = fileURLToPath(
  new URL('../../../infra/cloudformation/verax-control-reader.yaml', import.meta.url),
);
/**
 * A conta AWS conectada da demonstração (`account(1, ...)` em mocks/admin.ts): com erro de permissão numa fonte de
 * achados, e as outras fontes de achados cada uma numa situação.
 */
const AWS_ACCOUNT = '018f2c1e-0000-7000-8000-0000000c0001';
const AWS_DIALOG = 'Conta AWS 111122223333';
const CONSOLE_URL = 'https://console.aws.amazon.com/cloudformation/home?region=sa-east-1#/stacks/create';
/** O "worker" da demonstração leva alguns segundos em cada passo, e a tela relê a cada 5 s. */
const STEP_TIMEOUT = 45_000;

async function violations(page: Page): Promise<string[]> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return results.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(' ')).join(', ')}`,
  );
}

/** A folga, em px, que o axe dá antes de tratar um quadro como rolável (`scrollable-region-focusable`). */
const AXE_SCROLL_TOLERANCE_PX = 13;
/** Os quadros de tabela da conta conectada da demonstração, pelo nome de cada um, com a aba que guarda cada um (E-04). */
const TABLE_FRAMES = [
  { name: 'Tabela: O que a descoberta não conseguiu ler', tab: 'Conexão e pilha' },
  { name: 'Tabela: Saúde da coleta de cada fonte autorizada', tab: 'Fontes lidas' },
  { name: 'Tabela: Regiões da conta e a leitura de cada uma', tab: 'Regiões' },
] as const;

/** Troca a aba do detalhe da conta já conectada pelo nome dela (sem a contagem). */
async function showTab(sheet: Locator, name: string) {
  await sheet.getByRole('tab', { name, exact: false }).click();
}

/** Nem a página nem o painel rolam de lado. */
async function expectNoSidewaysScroll(page: Page, sheet: Locator) {
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
  ).toBeLessThanOrEqual(1);
  const overflow = await sheet.evaluate((dialog) => {
    const scroller = dialog.querySelector('.overflow-y-auto');
    return scroller ? scroller.scrollWidth - scroller.clientWidth : 0;
  });
  expect(overflow).toBeLessThanOrEqual(1);
}

/**
 * A conta conectada da demonstração numa tela de celular, carregada: nem a página nem o painel rolam de lado (só as
 * tabelas, cada uma dentro do quadro dela).
 */
async function openOnPhone(page: Page, role: string, width: number): Promise<Locator> {
  await useRole(page, role);
  await page.setViewportSize({ width, height: 800 });
  await page.goto(`/cadastros/contas?conta=${AWS_ACCOUNT}`);
  const sheet = page.getByRole('dialog', { name: AWS_DIALOG });
  // A visão geral, e cada aba com tabela ou lista longa: nenhuma rola de lado.
  await expect(sheet.getByRole('region', { name: 'Visão geral da conta' })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expectNoSidewaysScroll(page, sheet);
  await showTab(sheet, 'Fora da leitura');
  await expect(sheet.getByRole('region', { name: 'Fontes de log' })).toBeVisible();
  await expectNoSidewaysScroll(page, sheet);
  await showTab(sheet, 'Fontes lidas');
  await expect(sheet.getByRole('region', { name: 'Fontes autorizadas' })).toBeVisible();
  await expectNoSidewaysScroll(page, sheet);
  return sheet;
}

async function useRole(page: Page, role: string, theme: 'light' | 'dark' = 'light') {
  await page.addInitScript(
    ([mockRole, value]) => {
      window.localStorage.setItem('verax.mock.role', mockRole);
      window.localStorage.setItem('verax.theme', value);
    },
    [role, theme] as const,
  );
  await skipDemoTour(page);
}

/** O padrão gravado para um parâmetro no arquivo da pilha: a linha `Default:` do bloco dele. */
function parameterDefault(template: string, parameter: string): string | undefined {
  const lines = template.split('\n').map((line) => line.trimEnd());
  const block = lines.slice(lines.indexOf(`  ${parameter}:`) + 1);
  const end = block.findIndex((line) => line.startsWith('  ') && !line.startsWith('   '));
  return block
    .slice(0, end === -1 ? block.length : end)
    .find((line) => line.startsWith('    Default: '))
    ?.slice('    Default: '.length);
}

test.describe('onboarding self-service da AWS (modo mock)', () => {
  for (const theme of ['light', 'dark'] as const) {
    test(`do cadastro à coleta (${theme === 'light' ? 'claro' : 'escuro'}): conectar, descobrir, autorizar e acompanhar, sem violação de acessibilidade`, async ({
      page,
      context,
    }) => {
      test.setTimeout(180_000);
      // O console da AWS não é aberto de verdade: a aba nova recebe uma página em branco.
      await context.route('https://console.aws.amazon.com/**', (route) =>
        route.fulfill({ status: 200, contentType: 'text/html', body: '<title>CloudFormation</title>' }),
      );
      await useRole(page, 'admin_verax', theme);
      await page.goto('/cadastros/contas');
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

      // Cadastro: só o ID da conta e a região principal; os buckets ficam recolhidos em "Avançado".
      await page.getByRole('button', { name: 'Cadastrar conta' }).click();
      const create = page.getByRole('dialog', { name: 'Cadastrar conta' });
      await expect(create.getByLabel('Região principal')).toHaveValue('sa-east-1');
      await expect(create.getByLabel('Nome do bucket')).toHaveCount(0);
      await create.getByLabel('ID da conta AWS').fill('135792468024');
      expect(await violations(page)).toEqual([]);
      await create.getByRole('button', { name: 'Cadastrar conta' }).click();
      await expect(create.getByText(/Conta AWS 135792468024 cadastrada/)).toBeVisible();
      // O acompanhamento é no detalhe da conta, aberto pela tabela.
      await page.keyboard.press('Escape');
      await page.getByRole('button', { name: /135792468024/ }).click();
      const sheet = page.getByRole('dialog', { name: 'Conta AWS 135792468024' });
      const situation = sheet.getByRole('region', { name: 'Situação da conexão' });
      const status = situation.getByRole('status');
      await expect(status).toContainText('Não conectada');

      // Antes de conectar: o que a integração faz e o que o cliente autoriza, com a nota honesta dos buckets.
      const connect = sheet.getByRole('region', { name: 'Conectar a conta 135792468024' });
      const choices = connect.getByRole('group', { name: 'O que você autoriza' });
      await expect(choices.getByRole('checkbox', { name: 'Logs de serviços da AWS no S3' })).toBeChecked();
      await expect(choices).toContainText('só os nomes, nunca o conteúdo');
      await expect(choices).toContainText('Nada é criado nem alterado na sua conta AWS');
      const button = connect.getByRole('button', { name: 'Conectar com AWS' });
      await expect(button).toBeEnabled();
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
      expect(await violations(page)).toEqual([]);

      // Um clique: o arquivo preenchido baixado e o CloudFormation aberto em outra aba.
      const [download, popup] = await Promise.all([
        page.waitForEvent('download'),
        context.waitForEvent('page'),
        button.click(),
      ]);
      expect(download.suggestedFilename()).toBe('verax-control-reader-135792468024.yaml');
      const original = readFileSync(READER_TEMPLATE, 'utf8').split('\n');
      const kept = new Set(original);
      const changed = readFileSync(await download.path(), 'utf8')
        .split('\n')
        .filter((line) => !kept.has(line));
      expect(changed.length).toBeGreaterThan(0);
      expect(changed.every((line) => line.startsWith('    Default: '))).toBe(true);
      await popup.waitForURL(CONSOLE_URL);
      // A aba aberta não tem acesso a esta.
      expect(await popup.evaluate(() => window.opener === null)).toBe(true);
      await popup.close();

      // A espera pela pilha, pelo estado da API: os passos, o aviso e o prazo.
      const waiting = sheet.getByRole('region', { name: 'Crie a pilha na AWS' });
      await expect(waiting).toContainText('Carregar um arquivo de modelo');
      await expect(waiting).toContainText('O Verax não enxerga a pilha enquanto ela é criada.');
      await expect(waiting).toContainText('Tempo restante para criar a pilha');
      await expect(status).toContainText('Aguardando autorização na AWS');
      await expect(waiting.getByRole('button', { name: 'Baixar o arquivo de novo' })).toBeEnabled();
      await expect(waiting.getByRole('link', { name: /Abrir o CloudFormation/ })).toHaveAttribute(
        'href',
        CONSOLE_URL,
      );
      // Quem prefere a CLI: o comando lê o arquivo que o botão baixou, pelo nome dele.
      await waiting.getByText('Prefere a CLI?').click();
      await expect(waiting.getByText(/^aws cloudformation deploy/)).toContainText(
        `--template-file ${download.suggestedFilename()} `,
      );
      expect(await violations(page)).toEqual([]);

      // Sem clique nenhum: a pilha "fica pronta", o Verax entra, descobre a conta e põe na leitura, a partir de hoje, o
      // que consegue ler (decisão de 04/12/2026: nada de autorizar uma a uma). A conta passa a abrir em abas (E-04).
      await expect(sheet.getByRole('tab', { name: 'Visão geral' })).toBeVisible({ timeout: STEP_TIMEOUT });
      await expect(waiting).toHaveCount(0);
      await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
      expect(await violations(page)).toEqual([]);
      await showTab(sheet, 'Conexão e pilha');
      await expect(sheet.getByRole('region', { name: 'Pilha na AWS' })).toContainText('versão 6 (atual)');
      const found = sheet.getByRole('region', { name: 'O que encontramos' });
      await expect(found).toContainText('Última descoberta: completa');
      await expect(found).toContainText('Instâncias (EC2)');
      await expect(found).toContainText('Serviços identificados');
      expect(await violations(page)).toEqual([]);

      // O que ficou fora da leitura, com o motivo: o que pede permissão, o que não está ligado na AWS, o que ainda não é
      // coletado, o log do ECS no CloudWatch (volume alto, à espera do leitor de passagem) e o grupo de métricas, que
      // nasce fora (e o cliente liga, se quiser). O log do WAF tem o leitor de passagem: não fica fora.
      await showTab(sheet, 'Fora da leitura');
      const sources = sheet.getByRole('region', { name: 'Fontes de log' });
      await expect(sources.getByRole('region', { name: /^Precisam de permissão adicional/ })).toBeVisible();
      await expect(sources.getByRole('region', { name: /^Não habilitadas na AWS/ })).toContainText(
        'o Verax só liga, a seu pedido, o log de acesso de um balanceador, e nada mais',
      );
      await expect(sources.getByRole('region', { name: /^Ainda não coletadas/ })).toBeVisible();
      const groups = sources.getByRole('region', { name: /^Grupos do CloudWatch Logs/ });
      await expect(groups).toContainText('Logs de aplicação podem conter dados pessoais.');
      await groups.getByLabel('Buscar grupo de logs').fill('/ecs/loja-web');
      await expect(groups.getByRole('status')).toContainText('Mostrando 1 de 1 grupo.');
      await expect(groups).toContainText('fora da leitura por padrão: volume alto');
      await expect(groups).toContainText('até o Verax ter o leitor de passagem deste tipo de grupo');
      await groups.getByLabel('Buscar grupo de logs').fill('performance');
      await expect(groups.getByRole('status')).toContainText('Mostrando 1 de 1 grupo.');
      await expect(groups).toContainText('fora da leitura por padrão');
      // Nenhum comando para rodar na AWS: tudo é escolhido aqui.
      await expect(sources).not.toContainText('aws logs tag-resource');
      expect(await violations(page)).toEqual([]);
      // "Ler" o grupo de métricas: a confirmação na própria linha, e ele passa a ser lido.
      await groups.getByRole('button', { name: /^Ler: .*\/performance$/ }).click();
      expect(await violations(page)).toEqual([]);
      await groups.getByRole('button', { name: 'Confirmar: ler' }).click();
      // Lido, ele sai de "Fora da leitura".
      await expect(sources.getByRole('button', { name: /^Ler: .*\/performance$/ })).toHaveCount(0);

      // As lidas: a trilha, o GuardDuty e o grupo do banco por padrão (o Wazuh do nó o lê), e o log do WAF no CloudWatch,
      // lido de passagem (a tarefa waf-insights do worker).
      await showTab(sheet, 'Fontes lidas');
      const monitor = sheet.getByRole('region', { name: 'Fontes autorizadas' });
      await expect(monitor.getByRole('rowheader', { name: /management-events/ })).toContainText(
        'Lida por padrão',
      );
      const database = monitor.getByRole('rowheader', { name: /loja-db\/postgresql/ });
      await expect(database).toContainText('Lida por padrão');
      await expect(database).toContainText('Sensível');
      await expect(database).not.toContainText('Lida de passagem');
      const waf = monitor.getByRole('rowheader', { name: /aws-waf-logs-loja-api/ });
      await expect(waf).toContainText('Lida por padrão');
      await expect(waf).toContainText('Lida de passagem');
      // O grupo ligado pelo cliente não é "lido por padrão": alguém o pôs na leitura.
      await expect(monitor.getByRole('rowheader', { name: /\/performance/ })).not.toContainText(
        'Lida por padrão',
      );
      expect(await violations(page)).toEqual([]);

      // Os coletores da demonstração começam a ler: todas coletando, e só então o estado é "Coletando eventos".
      await showTab(sheet, 'Conexão e pilha');
      await expect(status).toContainText('Coletando eventos', { timeout: STEP_TIMEOUT });
      await expect(status).not.toContainText('pendências');
      await expect(
        situation.getByRole('list', { name: 'Passos da conexão' }).locator('[aria-current="step"]'),
      ).toContainText('Coletando eventos');
      expect(await violations(page)).toEqual([]);

      // "Remover da leitura" pede a confirmação, e a fonte vai para fora da leitura, com o "Voltar a ler".
      await showTab(sheet, 'Fontes lidas');
      await monitor.getByRole('button', { name: /^Remover da leitura: GuardDuty \(API\)/ }).click();
      expect(await violations(page)).toEqual([]);
      await monitor.getByRole('button', { name: 'Confirmar a remoção' }).click();
      await expect(monitor.getByRole('rowheader', { name: /GuardDuty \(API\)/ })).toHaveCount(0);
      await showTab(sheet, 'Fora da leitura');
      const available = sources.getByRole('region', { name: /^Disponíveis para coletar/ });
      await expect(available).toContainText('Removida da leitura em');
      await available.getByRole('button', { name: /^Voltar a ler: GuardDuty \(API\)/ }).click();
      expect(await violations(page)).toEqual([]);
      await available.getByRole('button', { name: 'Confirmar: voltar a ler' }).click();
      await showTab(sheet, 'Fontes lidas');
      await expect(monitor.getByRole('rowheader', { name: /GuardDuty \(API\)/ })).toBeVisible();
    });
  }

  test('a escolha do "Conectar com AWS" fica gravada: o arquivo sai com ela, a pilha lida bate e a tela reaberta a traz de volta', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    await context.route('https://console.aws.amazon.com/**', (route) =>
      route.fulfill({ status: 200, contentType: 'text/html', body: '<title>CloudFormation</title>' }),
    );
    await useRole(page, 'admin_verax');
    await page.goto('/cadastros/contas');
    await page.getByRole('button', { name: 'Cadastrar conta' }).click();
    const create = page.getByRole('dialog', { name: 'Cadastrar conta' });
    await create.getByLabel('ID da conta AWS').fill('246813579135');
    await create.getByRole('button', { name: 'Cadastrar conta' }).click();
    await expect(create.getByText(/Conta AWS 246813579135 cadastrada/)).toBeVisible();
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: /246813579135/ }).click();
    const sheet = page.getByRole('dialog', { name: 'Conta AWS 246813579135' });

    // O cliente desliga uma das autorizações antes de conectar.
    const connect = sheet.getByRole('region', { name: 'Conectar a conta 246813579135' });
    await connect
      .getByRole('group', { name: 'O que você autoriza' })
      .getByRole('checkbox', { name: 'Grupos do CloudWatch Logs da conta' })
      .uncheck();
    const [download, popup] = await Promise.all([
      page.waitForEvent('download'),
      context.waitForEvent('page'),
      connect.getByRole('button', { name: 'Conectar com AWS' }).click(),
    ]);
    await popup.close();
    // O arquivo sai com a escolha: só a leitura dos grupos de logs desligada.
    const file = readFileSync(await download.path(), 'utf8');
    expect(parameterDefault(file, 'ReadLogGroups')).toBe("'false'");
    expect(parameterDefault(file, 'ReadAwsServiceLogs')).toBe("'true'");
    expect(parameterDefault(file, 'ReadSecurityFindings')).toBe("'true'");
    expect(parameterDefault(file, 'ReadRuntimeHealth')).toBe("'true'");

    // A pilha "fica pronta" como o cliente escolheu: o que ela deixa ler entra na leitura (a conta abre em abas), e a
    // tela mostra a autorização desligada, sem acusar diferença.
    await expect(sheet.getByRole('tab', { name: 'Visão geral' })).toBeVisible({ timeout: STEP_TIMEOUT });
    await showTab(sheet, 'Conexão e pilha');
    const stack = sheet.getByRole('region', { name: 'Pilha na AWS' });
    await expect(stack).toContainText('Grupos do CloudWatch Logs da conta: desligada');
    await expect(stack).toContainText('Achados de segurança: ligada');
    await expect(stack).toContainText('Saúde da operação: ligada');
    await expect(stack.getByText(/não está como você escolheu aqui/)).toHaveCount(0);

    // Fechada e aberta de novo, a tela volta com a escolha gravada, e não com todas ligadas.
    await page.keyboard.press('Escape');
    await expect(sheet).toHaveCount(0);
    await page.getByRole('button', { name: /246813579135/ }).click();
    await showTab(sheet, 'Conexão e pilha');
    await expect(
      stack.getByRole('checkbox', { name: 'Grupos do CloudWatch Logs da conta' }),
    ).not.toBeChecked();
    await expect(stack.getByRole('checkbox', { name: 'Achados de segurança' })).toBeChecked();
    await expect(stack.getByRole('checkbox', { name: 'Logs de serviços da AWS no S3' })).toBeChecked();
  });

  test('a conta conectada no celular: as tabelas rolam por dentro, sem rolagem horizontal da página', async ({
    page,
  }) => {
    await openOnPhone(page, 'admin_verax', 360);
    expect(await violations(page)).toEqual([]);
  });

  test('a conta conectada a 320 px: os quadros das tabelas rolam de lado, têm nome e recebem o foco do teclado', async ({
    page,
  }) => {
    // Quem administra o cliente não tem, no cabeçalho, o seletor de cliente da Verax (que a 320 px passa da tela).
    const sheet = await openOnPhone(page, 'admin_cliente', 320);
    // Nesta largura os quadros rolam de lado em qualquer sistema, bem além da folga que o axe dá antes de tratar
    // um quadro como rolável (a 360 px, o das leituras que ficaram de fora só passa dela com a fonte do Linux). É o
    // que faz a regra `scrollable-region-focusable` valer aqui, e não só na integração contínua.
    // Cada quadro é uma região com o nome da tabela dele, alcançável pelo teclado (sem mouse, é o foco no quadro que
    // deixa rolar até as colunas da direita). Cada um fica numa aba (E-04).
    await expect(sheet.locator('.overflow-x-auto')).toHaveCount(TABLE_FRAMES.length);
    for (const { name, tab } of TABLE_FRAMES) {
      await showTab(sheet, tab);
      const frame = sheet.getByRole('region', { name, exact: true });
      const overflow = await frame.evaluate((element) => element.scrollWidth - element.clientWidth);
      expect(overflow).toBeGreaterThan(2 * AXE_SCROLL_TOLERANCE_PX);
      expect(await violations(page)).toEqual([]);
      await expect(frame).toHaveAttribute('tabindex', '0');
      await frame.focus();
      await expect(frame).toBeFocused();
    }
    // Com o foco no quadro, as setas rolam a tabela.
    const monitor = sheet.getByRole('region', { name: TABLE_FRAMES[1].name, exact: true });
    await showTab(sheet, TABLE_FRAMES[1].tab);
    await monitor.focus();
    await page.keyboard.press('ArrowRight');
    await expect.poll(() => monitor.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
  });

  test('as fontes de achados da conta conectada (escuro): cada situação com o texto dela, e o "Tentar de novo" espera os 30 s', async ({
    page,
  }) => {
    test.setTimeout(90_000);
    await useRole(page, 'admin_verax', 'dark');
    await page.goto(`/cadastros/contas?conta=${AWS_ACCOUNT}`);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    const sheet = page.getByRole('dialog', { name: AWS_DIALOG });
    await showTab(sheet, 'Conexão e pilha');
    await expect(
      sheet.getByRole('region', { name: 'Situação da conexão' }).getByRole('status'),
    ).toContainText('Erro de permissão');
    await showTab(sheet, 'Fontes lidas');
    const monitor = sheet.getByRole('region', { name: 'Fontes autorizadas' });
    // Sem achado nenhum, limitada pela AWS, sem a permissão de leitura e desligada na conta.
    await expect(monitor).toContainText('Sincronizada, sem achados novos');
    await expect(monitor).toContainText('A leitura deu certo, e o serviço ainda não trouxe nenhum achado.');
    await expect(monitor).toContainText('Falta permissão: a AWS negou a ação access-analyzer:ListFindings.');
    await expect(monitor).toContainText('O serviço foi desligado na conta depois da autorização.');
    const throttled = monitor.getByRole('row').filter({ hasText: 'A AWS está limitando as chamadas' });
    await expect(throttled).toHaveCount(1);
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await violations(page)).toEqual([]);

    // O clique pede a leitura da fonte agora; respondido, o botão espera o intervalo da mesma fonte.
    await throttled.getByRole('button', { name: /^Tentar de novo: Security Hub/ }).click();
    const waiting = throttled.getByRole('button', { name: /^Tentar de novo em \d+ s: Security Hub/ });
    await expect(waiting).toBeVisible({ timeout: 20_000 });
    await expect(waiting).toBeDisabled();
    // A espera é só daquela fonte.
    await expect(monitor.getByRole('button', { name: /^Tentar de novo: / }).first()).toBeEnabled();
    expect(await violations(page)).toEqual([]);
  });

  test('quem só lê acompanha a conta, sem conectar, autorizar nem revogar', async ({ page }) => {
    await useRole(page, 'leitura');
    await page.goto(`/cadastros/contas?conta=${AWS_ACCOUNT}`);
    const sheet = page.getByRole('dialog', { name: AWS_DIALOG });
    await showTab(sheet, 'Conexão e pilha');
    await expect(
      sheet.getByRole('region', { name: 'Situação da conexão' }).getByRole('status'),
    ).toContainText('Erro de permissão');
    await showTab(sheet, 'Fontes lidas');
    await expect(sheet.getByRole('region', { name: 'Fontes autorizadas' })).toBeVisible();
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    // Em nenhuma aba.
    for (const tab of await sheet.getByRole('tab').all()) {
      await tab.click();
      await expect(
        sheet.getByRole('button', {
          name: /Verificar|Conectar|Autorizar|Remover da leitura|Voltar a ler|Descobrir|Tentar/,
        }),
      ).toHaveCount(0);
      expect(await violations(page)).toEqual([]);
    }
  });
});
