import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  AWS_READER_AUDIENCE,
  awsReaderRoleArn,
  cloudAccountSchema,
  GLOBAL_KEY_REFUSED_MESSAGE,
  paginatedSchema,
  temporaryPasswordSchema,
  tenantCreatedSchema,
  tenantSummarySchema,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { QueryClient } from '@tanstack/react-query';
import { AWS_READER_TEMPLATE_URL } from '@/features/admin/aws-reader-template';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import {
  DEMO_ACCOUNTS,
  DEMO_ALFA_MORE_BUCKETS,
  DEMO_CLOUDFLARE_TOKEN_SUFFIX,
  DEMO_EGRESS_IPS,
  DEMO_NODE_SERVICE_ACCOUNT_ID,
  DEMO_SINK_TOPIC_PREFIX,
  demoMe,
} from '@/mocks/fixtures';
import { demoAdminStore } from '@/mocks/admin';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { routes } from '@/routes/router';
import {
  authorizedSourceFixture,
  checksFixture,
  legacySourceFixture,
  onboardingFixture,
} from '@/test/aws-onboarding-fixtures';
import { onboardingApi } from '@/test/aws-onboarding-harness';
import { readerTemplateHandler } from '@/test/aws-reader-template';
import { stubObjectUrls } from '@/test/object-url';

// Os formulários são preenchidos letra por letra: com a suíte inteira em paralelo, passam dos 5 s padrão.
const FORM_TIMEOUT = 15_000;
/** O "Conectar" e o "Verificar" esperam a tela reler a conta (a cada 5 s) até o "worker" da demonstração responder. */
const AWS_CHECK_TIMEOUT = 40_000;
/** As contas AWS da demonstração (`account(1, ...)` e `account(2, ...)` em mocks/admin.ts). */
const DEMO_AWS_ALFA_ID = '018f2c1e-0000-7000-8000-0000000c0001';
const DEMO_AWS_HOMOLOGACAO_ID = '018f2c1e-0000-7000-8000-0000000c0002';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
let objectUrls: ReturnType<typeof stubObjectUrls> | undefined;
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  vi.restoreAllMocks();
  objectUrls?.restore();
  objectUrls = undefined;
});
afterAll(() => server.close());

function renderAt(
  path: string,
  state: MockState = { me: demoMe('admin_cliente') },
  client: QueryClient = createQueryClient(),
  /** Respostas que valem antes das do mock (o MSW usa a primeira que casa). */
  overrides: Parameters<typeof server.use> = [],
) {
  // O template do papel de leitura é servido pelo próprio painel; no teste, pelo arquivo do repositório.
  server.use(...overrides, readerTemplateHandler(), ...createHandlers(state));
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

/** Abre uma aba do detalhe da conta AWS já conectada (E-04): o nome dela, sem a contagem. */
async function showTab(sheet: HTMLElement, name: string) {
  await userEvent.click(await within(sheet).findByRole('tab', { name: (tab) => tab.startsWith(name) }));
}

const rowsOf = async (caption: string) =>
  within(await screen.findByRole('table', { name: caption }))
    .getAllByRole('row')
    .slice(1);

/** A senha temporária do mock tem o formato da API: quatro grupos de cinco, sem caracteres ambíguos. */
const TEMPORARY_PASSWORD =
  /^[A-HJ-NP-Za-km-z2-9]{5}-[A-HJ-NP-Za-km-z2-9]{5}-[A-HJ-NP-Za-km-z2-9]{5}-[A-HJ-NP-Za-km-z2-9]{5}$/;

describe('Clientes (T7.1)', { timeout: FORM_TIMEOUT }, () => {
  it('lista, valida e cadastra com o primeiro administrador; a senha temporária dele aparece uma vez', async () => {
    // Com `setup`, a área de transferência simulada do user-event recebe a cópia.
    const user = userEvent.setup();
    renderAt('/cadastros/clientes', { me: demoMe('admin_verax') });
    expect(await rowsOf('Clientes')).toHaveLength(3);
    await user.click(screen.getByRole('button', { name: 'Novo cliente' }));
    const sheet = await screen.findByRole('dialog', { name: 'Novo cliente' });
    await user.click(within(sheet).getByRole('button', { name: 'Cadastrar cliente' }));
    expect(within(sheet).getByLabelText('Nome')).toHaveAccessibleDescription('Preencha este campo.');
    expect(within(sheet).getByLabelText('Nome do administrador')).toHaveAccessibleDescription(
      'Preencha este campo.',
    );

    await user.type(within(sheet).getByLabelText('Nome'), 'Cliente Novo Gama');
    await user.type(within(sheet).getByLabelText(/^CNPJ/), '45.723.174/0001-10');
    await user.type(within(sheet).getByLabelText('Plano'), 'Postura');
    await user.type(within(sheet).getByLabelText('Nome do contato'), 'Gabriel Lima');
    await user.type(within(sheet).getByLabelText('E-mail do contato'), 'gabriel@exemplo.com.br');
    await user.type(within(sheet).getByLabelText('Nome do administrador'), 'Helena Prado');
    await user.type(within(sheet).getByLabelText('E-mail do administrador'), 'helena-sem-arroba');
    await user.click(within(sheet).getByRole('button', { name: 'Cadastrar cliente' }));
    expect(within(sheet).getByLabelText('E-mail do administrador')).toHaveAccessibleDescription(
      'E-mail inválido.',
    );
    await user.clear(within(sheet).getByLabelText('E-mail do administrador'));
    await user.type(within(sheet).getByLabelText('E-mail do administrador'), 'helena@exemplo.com.br');
    await user.click(within(sheet).getByRole('button', { name: 'Cadastrar cliente' }));

    // O formulário sai da tela; no lugar, a senha temporária do administrador, com o foco.
    const notice = await within(sheet).findByRole('region', { name: 'Senha temporária de Helena Prado' });
    expect(within(sheet).getByRole('status')).toHaveTextContent(
      'Cliente Cliente Novo Gama cadastrado. Conta de Helena Prado (helena@exemplo.com.br) criada como administrador do cliente.',
    );
    expect(within(notice).getByRole('heading', { name: 'Senha temporária de Helena Prado' })).toHaveFocus();
    const password = within(notice).getByText(TEMPORARY_PASSWORD);
    expect(password.tagName).toBe('CODE');
    expect(notice).toHaveTextContent('Ela só aparece agora.');
    expect(notice).toHaveTextContent('canal seguro');
    expect(notice).toHaveTextContent(
      'No primeiro login, a pessoa troca esta senha por uma só dela e cadastra o MFA.',
    );
    await user.click(within(notice).getByRole('button', { name: 'Copiar' }));
    expect(await within(notice).findByRole('button', { name: 'Copiada' })).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(password.textContent);

    await user.click(within(notice).getByRole('button', { name: 'Concluir' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(async () => expect(await rowsOf('Clientes')).toHaveLength(4));

    // Reabrir o cadastro não traz a senha de volta.
    await user.click(screen.getByRole('button', { name: 'Novo cliente' }));
    const again = await screen.findByRole('dialog', { name: 'Novo cliente' });
    expect(within(again).getByLabelText('Nome do administrador')).toHaveValue('');
    expect(within(again).queryByText(password.textContent ?? '')).not.toBeInTheDocument();
  });

  it('edita e desativa um cliente existente, sem o primeiro administrador no formulário', async () => {
    renderAt('/cadastros/clientes', { me: demoMe('admin_verax') });
    await userEvent.click(await screen.findByRole('button', { name: 'Cliente Demo Beta' }));
    const sheet = await screen.findByRole('dialog', { name: 'Cliente' });
    expect(await within(sheet).findByDisplayValue('Postura e alertas')).toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Nome do administrador')).not.toBeInTheDocument();
    await userEvent.click(within(sheet).getByRole('button', { name: 'Desativar cliente' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const beta = (await rowsOf('Clientes')).find((row) => row.textContent?.includes('Beta')) as HTMLElement;
    await waitFor(() => expect(beta).toHaveTextContent('Inativo'));
  });

  it('o mock recusa como a API: e-mail do administrador já usado em qualquer cliente (409), sem criar o cliente', async () => {
    const state: MockState = { me: demoMe('admin_verax') };
    server.use(...createHandlers(state));
    const body = (email: string) => ({
      name: 'Cliente Repetido',
      cnpj: '04.252.011/0001-10',
      plan: 'Postura',
      escalationContact: { name: 'Ana', email: 'ana@exemplo.com.br' },
      firstAdmin: { name: 'Marina Alves', email },
    });
    await expect(api.post('/v1/tenants', body('marina.alves@exemplo.com.br'))).rejects.toMatchObject({
      status: 409,
    });
    const list = await api.get('/v1/tenants?pageSize=100', paginatedSchema(tenantSummarySchema));
    expect(list.items.some((tenant) => tenant.name === 'Cliente Repetido')).toBe(false);
    const created = await api.post('/v1/tenants', body('nova@exemplo.com.br'), tenantCreatedSchema);
    expect(created.firstAdmin).toMatchObject({ name: 'Marina Alves', email: 'nova@exemplo.com.br' });
    expect(created.firstAdmin.temporaryPassword).toMatch(TEMPORARY_PASSWORD);
  });
});

describe('Usuários (T7.2)', { timeout: FORM_TIMEOUT }, () => {
  it('cria com validação; a senha temporária aparece uma vez, e a lista indica quem ainda está com ela', async () => {
    // Com `setup`, a área de transferência simulada do user-event recebe a cópia.
    const user = userEvent.setup();
    renderAt('/cadastros/usuarios');
    const before = await rowsOf('Usuários do cliente');
    expect(before).toHaveLength(6);
    expect(before.find((row) => row.textContent?.includes('Carlos Dev'))).toHaveTextContent(
      'Com senha temporária',
    );
    expect(before.find((row) => row.textContent?.includes('Ana Souza'))).not.toHaveTextContent(
      'Com senha temporária',
    );

    await user.click(screen.getByRole('button', { name: 'Criar usuário' }));
    let sheet = await screen.findByRole('dialog', { name: 'Criar usuário' });
    await user.type(within(sheet).getByLabelText('Nome'), 'Bruna Melo');
    await user.type(within(sheet).getByLabelText('E-mail'), 'bruna-sem-arroba');
    await user.click(within(sheet).getByRole('button', { name: 'Criar usuário' }));
    expect(within(sheet).getByLabelText('E-mail')).toHaveAccessibleDescription('E-mail inválido.');
    await user.clear(within(sheet).getByLabelText('E-mail'));
    await user.type(within(sheet).getByLabelText('E-mail'), 'bruna@exemplo.com.br');
    await user.selectOptions(within(sheet).getByLabelText('Papel'), 'leitura');
    await user.click(within(sheet).getByRole('button', { name: 'Criar usuário' }));

    const notice = await within(sheet).findByRole('region', { name: 'Senha temporária de Bruna Melo' });
    expect(within(sheet).getByRole('status')).toHaveTextContent(
      'Conta de Bruna Melo (bruna@exemplo.com.br) criada.',
    );
    // O formulário saiu da tela: o foco vai para a senha.
    expect(within(notice).getByRole('heading', { name: 'Senha temporária de Bruna Melo' })).toHaveFocus();
    const password = within(notice).getByText(TEMPORARY_PASSWORD);
    expect(password.tagName).toBe('CODE');
    expect(notice).toHaveTextContent('Ela só aparece agora.');
    expect(notice).toHaveTextContent('canal seguro');
    expect(notice).toHaveTextContent(/Vale até \d{2}\/\d{2}\/\d{4},? \d{2}:\d{2} \(72 horas\)/);
    expect(notice).toHaveTextContent(
      'No primeiro login, a pessoa troca esta senha por uma só dela e cadastra o MFA.',
    );

    await user.click(within(notice).getByRole('button', { name: 'Copiar' }));
    expect(await within(notice).findByRole('button', { name: 'Copiada' })).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(password.textContent);

    await user.click(within(notice).getByRole('button', { name: 'Concluir' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(async () =>
      expect(
        (await rowsOf('Usuários do cliente')).find((row) =>
          row.textContent?.includes('bruna@exemplo.com.br'),
        ),
      ).toHaveTextContent('Com senha temporária'),
    );

    // Reabrir o cadastro não traz a senha de volta.
    await user.click(screen.getByRole('button', { name: 'Criar usuário' }));
    sheet = await screen.findByRole('dialog', { name: 'Criar usuário' });
    expect(within(sheet).getByLabelText('Nome')).toHaveValue('');
    expect(within(sheet).queryByText(password.textContent ?? '')).not.toBeInTheDocument();
  });

  it('gera senha temporária só depois da confirmação, e a nova aparece uma vez', async () => {
    renderAt('/cadastros/usuarios');
    await userEvent.click(await screen.findByRole('button', { name: /Ana Souza/ }));
    const sheet = await screen.findByRole('dialog', { name: 'Ana Souza' });
    await userEvent.click(within(sheet).getByRole('button', { name: 'Gerar senha temporária' }));
    const confirmation = within(sheet).getByRole('group', { name: 'Confirmação' });
    expect(confirmation).toHaveAccessibleDescription(
      'A senha atual de Ana Souza deixa de valer, e as sessões abertas da conta caem na hora.',
    );
    // Desistir não gera nada.
    await userEvent.click(within(confirmation).getByRole('button', { name: 'Cancelar' }));
    await userEvent.click(within(sheet).getByRole('button', { name: 'Gerar senha temporária' }));
    await userEvent.click(within(sheet).getByRole('button', { name: 'Gerar e encerrar as sessões' }));

    const notice = await within(sheet).findByRole('region', { name: 'Senha temporária de Ana Souza' });
    expect(within(sheet).getByRole('status')).toHaveTextContent(
      'A anterior deixou de valer, e as sessões abertas foram encerradas.',
    );
    const password = within(notice).getByText(TEMPORARY_PASSWORD).textContent ?? '';
    // Ana já tem MFA: ele continua valendo.
    expect(notice).toHaveTextContent('O MFA já cadastrado continua valendo.');

    await userEvent.click(within(notice).getByRole('button', { name: 'Concluir' }));
    expect(
      await within(sheet).findByText('Ainda com a senha temporária: não entrou nem trocou a senha.'),
    ).toBeInTheDocument();
    expect(within(sheet).queryByText(password)).not.toBeInTheDocument();
  });

  it('troca o papel e desativa o acesso; conta desativada não recebe senha temporária', async () => {
    renderAt('/cadastros/usuarios');
    await userEvent.click(await screen.findByRole('button', { name: /Ana Souza/ }));
    const sheet = await screen.findByRole('dialog', { name: 'Ana Souza' });
    await userEvent.selectOptions(within(sheet).getByLabelText('Papel'), 'leitura');
    await waitFor(() => expect(within(sheet).getByLabelText('Papel')).toHaveValue('leitura'));
    await userEvent.click(within(sheet).getByRole('button', { name: 'Desativar acesso' }));
    expect(await within(sheet).findByRole('button', { name: 'Reativar acesso' })).toBeInTheDocument();
    expect(within(sheet).queryByRole('button', { name: 'Gerar senha temporária' })).not.toBeInTheDocument();
    expect(within(sheet).getByText(/Conta desativada: reative o acesso/)).toBeInTheDocument();
  });

  it('na própria conta, nenhuma ação: nem papel, nem desativar, nem senha temporária', async () => {
    renderAt('/cadastros/usuarios', { me: demoMe('admin_cliente', { userId: 'demo-marina.alves' }) });
    await userEvent.click(await screen.findByRole('button', { name: /Marina Alves/ }));
    const sheet = await screen.findByRole('dialog', { name: 'Marina Alves' });
    expect(within(sheet).getByText(/Ninguém altera o próprio acesso/)).toBeInTheDocument();
    expect(within(sheet).queryByRole('button', { name: 'Gerar senha temporária' })).not.toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Papel')).not.toBeInTheDocument();
    // Os próprios avisos por e-mail, só em Minha conta.
    expect(within(sheet).getByRole('link', { name: 'Minha conta' })).toHaveAttribute('href', '/minha-conta');
  });

  it("coluna Recebe alertas (PR-17'): o papel e a escolha de cada pessoa, só para ler", async () => {
    const state: MockState = { me: demoMe('admin_cliente', { userId: 'demo-marina.alves' }) };
    renderAt('/cadastros/usuarios', state);
    const table = await screen.findByRole('table', { name: 'Usuários do cliente' });
    expect(within(table).getByRole('columnheader', { name: 'Recebe alertas' })).toBeInTheDocument();
    const rows = await rowsOf('Usuários do cliente');
    const alertsOf = (name: string) => {
      const row = rows.find((candidate) => candidate.textContent?.includes(name));
      return within(row as HTMLElement)
        .getAllByRole('cell')
        .at(-1)?.textContent;
    };
    expect(alertsOf('Marina Alves')).toBe('Sim');
    expect(alertsOf('Ana Souza')).toBe('Sim');
    expect(alertsOf('João Lima')).toBe('Não (desligou)');
    expect(alertsOf('Diretoria')).toBe('Não (papel)');
    // Nada para mudar a escolha de outra pessoa: nem na linha, nem no detalhe.
    expect(within(table).queryByRole('checkbox')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /João Lima/ }));
    const sheet = await screen.findByRole('dialog', { name: 'João Lima' });
    expect(within(sheet).queryByRole('checkbox')).not.toBeInTheDocument();
  });

  it('o mock recusa como a API: a própria conta (403), conta desativada (409) e sem permissão (403)', async () => {
    const state: MockState = { me: demoMe('admin_cliente', { userId: 'demo-marina.alves' }) };
    server.use(...createHandlers(state));
    const generate = (id: string) =>
      api.post(`/v1/users/${id}/temporary-password`, undefined, temporaryPasswordSchema);

    await expect(generate('demo-marina.alves')).rejects.toMatchObject({ status: 403 });
    await expect(generate('demo-ex.funcionario')).rejects.toMatchObject({ status: 409 });
    await expect(generate('demo-carlos.dev')).resolves.toHaveProperty(
      'temporaryPassword',
      expect.stringMatching(TEMPORARY_PASSWORD),
    );
    state.me = demoMe('analista_cliente');
    await expect(generate('demo-carlos.dev')).rejects.toMatchObject({ status: 403 });
  });
});

describe('Contas cloud (T7.3)', { timeout: FORM_TIMEOUT }, () => {
  it('cadastrar conta AWS pede só o ID e a região principal, e leva ao "Conectar com AWS", sem chave nem ExternalId', async () => {
    const created: unknown[] = [];
    renderAt('/cadastros/contas', undefined, undefined, [
      http.post(`${API_URL}/v1/cloud-accounts`, async ({ request }) => {
        created.push(await request.clone().json());
        return undefined;
      }),
    ]);
    const rows = await rowsOf('Contas cloud do cliente');
    expect(rows).toHaveLength(4);
    expect(rows[0]).toHaveTextContent('Conectada');
    await userEvent.click(screen.getByRole('button', { name: 'Cadastrar conta' }));
    const sheet = await screen.findByRole('dialog', { name: 'Cadastrar conta' });
    // Só o ID e a região: nada de lista de regiões nem de bucket para digitar.
    expect(within(sheet).getByLabelText('Região principal')).toHaveValue('sa-east-1');
    expect(within(sheet).queryByLabelText('Regiões monitoradas')).not.toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Nome do bucket')).not.toBeInTheDocument();
    // Os buckets fora do padrão ficam recolhidos, para as exceções.
    expect(
      within(sheet).getByText('Avançado: buckets fora do padrão', { selector: 'summary' }).closest('details'),
    ).not.toHaveAttribute('open');
    await userEvent.type(within(sheet).getByLabelText('ID da conta AWS'), '1234');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(within(sheet).getByLabelText('ID da conta AWS')).toHaveAccessibleDescription(/12 dígitos/);
    expect(created).toEqual([]);
    await userEvent.clear(within(sheet).getByLabelText('ID da conta AWS'));
    await userEvent.type(within(sheet).getByLabelText('ID da conta AWS'), '210987654321');
    await userEvent.selectOptions(within(sheet).getByLabelText('Região principal'), 'us-east-1');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(await within(sheet).findByText(/Conta AWS 210987654321 cadastrada/)).toHaveTextContent(
      'Falta conectar a conta: é o próximo passo, abaixo.',
    );
    expect(created).toEqual([{ provider: 'aws', accountId: '210987654321', regions: ['us-east-1'] }]);
    const connect = await within(sheet).findByRole('region', { name: 'Conectar a conta 210987654321' });
    await waitFor(() =>
      expect(within(connect).getByRole('button', { name: 'Conectar com AWS' })).toBeEnabled(),
    );
    // O template sem preencher continua sendo o arquivo do repositório, servido pelo próprio painel.
    const download = within(connect).getByRole('link', { name: /Baixar o template/ });
    expect(download).toHaveAttribute('href', AWS_READER_TEMPLATE_URL);
    expect(download).toHaveAttribute('download', 'verax-control-reader.yaml');
    expect(AWS_READER_TEMPLATE_URL).toMatch(/verax-control-reader\.yaml$/);
    // O console abre na região escolhida.
    expect(within(connect).getByRole('link', { name: /CloudFormation/ })).toHaveAttribute(
      'href',
      'https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create',
    );
    expect(within(sheet).queryByText(/ExternalId/)).not.toBeInTheDocument();
  });

  it('AWS conectada: a situação, a pilha com os valores do nó, o que foi encontrado e as fontes', async () => {
    renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}`);
    const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
    // E-04: a conta já conectada abre na visão geral, que diz numa linha o que a lista e o selo dizem.
    const overview = await within(sheet).findByRole('region', { name: 'Visão geral da conta' });
    expect(overview).toHaveTextContent('Conectada, com 7 fontes que precisam de atenção');
    expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Visão geral');
    // Os dados da conta, a situação, a pilha e o que foi encontrado ficam em "Conexão e pilha".
    await showTab(sheet, 'Conexão e pilha');
    expect(within(sheet).getByText('Papel de leitura').nextElementSibling).toHaveTextContent(
      `arn:aws:iam::${DEMO_ACCOUNTS.alfaProducao}:role/verax/verax-control-reader`,
    );
    const status = await within(sheet).findByRole('region', { name: 'Situação da conexão' });
    // Uma fonte de achados da demonstração perdeu a permissão de leitura: a conta diz isso antes de tudo.
    expect(within(status).getByRole('status')).toHaveTextContent('Erro de permissão');
    // A conta conectada não oferece o "Conectar com AWS" de novo.
    expect(within(sheet).queryByRole('button', { name: 'Conectar com AWS' })).not.toBeInTheDocument();
    // A pilha: a autorização dos grupos de logs está desligada na demonstração, e o comando leva os valores do nó.
    const stack = within(sheet).getByRole('region', { name: 'Pilha na AWS' });
    expect(stack).toHaveTextContent('Grupos do CloudWatch Logs da conta: desligada');
    const command = within(stack).getByText(/^aws cloudformation deploy/);
    expect(command).toHaveTextContent(`NodeServiceAccountId=${DEMO_NODE_SERVICE_ACCOUNT_ID}`);
    expect(command).toHaveTextContent(`NodeEgressIps=${DEMO_EGRESS_IPS.join(',')}`);
    expect(command).toHaveTextContent(`Audience=${AWS_READER_AUDIENCE}`);
    expect(command).toHaveTextContent('--capabilities CAPABILITY_NAMED_IAM');
    expect(command).toHaveTextContent('ReadLogGroups=false');
    // Os três buckets cadastrados manualmente (trilha, GuardDuty e WAF), na ordem das fontes.
    expect(command).toHaveTextContent(
      `LogBucketArns=${[
        `arn:aws:s3:::trilha-${DEMO_ACCOUNTS.alfaProducao}`,
        `arn:aws:s3:::${DEMO_ALFA_MORE_BUCKETS.guardduty}`,
        `arn:aws:s3:::${DEMO_ALFA_MORE_BUCKETS.waf}`,
      ].join(',')}`,
    );
    expect(within(sheet).getByRole('region', { name: 'O que encontramos' })).toHaveTextContent(
      'Descoberta parcial: 3 leituras ficaram de fora.',
    );
    // As fontes dos buckets do cadastro estão no acompanhamento, como cadastradas manualmente.
    await showTab(sheet, 'Fontes lidas');
    const monitor = within(sheet).getByRole('region', { name: 'Fontes autorizadas' });
    expect(within(monitor).getAllByText('Cadastrada manualmente')).toHaveLength(3);
    // As fontes de achados, uma em cada situação: sem achado nenhum, limitada pela AWS, sem permissão e desligada.
    expect(monitor).toHaveTextContent('A leitura deu certo, e o serviço ainda não trouxe nenhum achado.');
    expect(monitor).toHaveTextContent('A AWS está limitando as chamadas a este serviço.');
    expect(monitor).toHaveTextContent('Falta permissão: a AWS negou a ação access-analyzer:ListFindings.');
    expect(monitor).toHaveTextContent('O serviço foi desligado na conta depois da autorização.');
    await showTab(sheet, 'Fora da leitura');
    expect(within(sheet).getByRole('region', { name: 'Fontes de log' })).toHaveTextContent(
      'A leitura de grupos de logs está desligada na pilha.',
    );
    // Os buckets do cadastro ficam na aba "Avançado", abertos porque a conta os tem.
    await showTab(sheet, 'Avançado');
    expect(
      within(sheet).getByText('Avançado: buckets fora do padrão', { selector: 'summary' }).closest('details'),
    ).toHaveAttribute('open');
  });

  describe('E-04: a conta AWS conectada em visão geral e abas', () => {
    it('a visão geral: os quatro números, o que precisa de atenção e o resumo do que é lido', async () => {
      renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}`);
      const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
      const overview = await within(sheet).findByRole('region', { name: 'Visão geral da conta' });
      const figure = (label: string) =>
        within(overview).getByText(label, { selector: 'dt' }).parentElement as HTMLElement;
      expect(figure('Fontes lidas')).toHaveTextContent('Fontes lidas1710 em dia ou começando');
      expect(figure('Precisam de atenção')).toHaveTextContent('Precisam de atenção71 por falta de permissão');
      expect(figure('Conferências da conexão')).toHaveTextContent(/\d de 9/);
      // As abas dizem quantas fontes guardam.
      expect(within(sheet).getByRole('tab', { name: 'Fontes lidas (17)' })).toBeInTheDocument();
      expect(within(sheet).getByRole('tab', { name: /^Fora da leitura \(\d+\)$/ })).toBeInTheDocument();
      // Cada item tem o motivo numa linha e o caminho até as ações; nenhuma ação é repetida aqui.
      const items = within(overview).getAllByRole('listitem');
      expect(items.length).toBeGreaterThanOrEqual(7);
      expect(
        within(overview).queryByRole('button', { name: /Remover da leitura|Voltar a ler|Tentar de novo/ }),
      ).toBeNull();
      const permission = items.find((item) =>
        item.textContent?.includes('IAM Access Analyzer'),
      ) as HTMLElement;
      expect(permission).toHaveTextContent(
        'Falta permissão: a AWS negou a ação access-analyzer:ListFindings.',
      );
      expect(
        within(overview).getByRole('heading', { name: /^Lendo normalmente \(10\)$/ }),
      ).toBeInTheDocument();
    });

    it('"Ver na tabela" abre a aba da fonte, e o endereço guarda a aba', async () => {
      const router = renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}`);
      const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
      const overview = await within(sheet).findByRole('region', { name: 'Visão geral da conta' });
      const item = within(overview)
        .getAllByRole('listitem')
        .find((candidate) => candidate.textContent?.includes('IAM Access Analyzer')) as HTMLElement;
      await userEvent.click(within(item).getByRole('link', { name: 'Ver na tabela' }));
      await waitFor(() =>
        expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Fontes lidas'),
      );
      expect(router.state.location.search).toContain('aba=fontes');
      const monitor = within(sheet).getByRole('region', { name: 'Fontes autorizadas' });
      expect(monitor).toHaveTextContent('Falta permissão: a AWS negou a ação access-analyzer:ListFindings.');
      // "Visão geral" volta pelo teclado: as setas andam entre as abas.
      await userEvent.click(within(sheet).getByRole('tab', { selected: true }));
      await userEvent.keyboard('{ArrowLeft}');
      // No CI, a troca de aba pelo teclado (e o endereço) passa de 1 s às vezes: a mesma folga das outras esperas daqui.
      await waitFor(
        () => expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Visão geral'),
        { timeout: 10_000 },
      );
      await waitFor(() => expect(router.state.location.search).not.toContain('aba='), { timeout: 10_000 });
    });

    it('a aba vem do endereço; fechar o painel tira a conta e a aba do endereço', async () => {
      const router = renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}&aba=avancado`);
      const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
      await waitFor(() =>
        expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Avançado'),
      );
      // Desativar e excluir ficam em "Avançado", com a mesma confirmação de antes.
      expect(within(sheet).getByRole('button', { name: 'Desativar monitoramento' })).toBeEnabled();
      expect(within(sheet).getByRole('region', { name: 'Buckets fora do padrão' })).toBeInTheDocument();
      await userEvent.keyboard('{Escape}');
      await waitFor(() => expect(router.state.location.search).not.toMatch(/conta=|aba=/));
    });

    it('o link de uma conferência leva à aba "Conexão e pilha"', async () => {
      renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}`);
      const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
      const overview = await within(sheet).findByRole('region', { name: 'Visão geral da conta' });
      const [check] = within(overview).getAllByRole('link', { name: 'Ver a conferência' });
      await userEvent.click(check as HTMLElement);
      await waitFor(() =>
        expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Conexão e pilha'),
      );
      expect(within(sheet).getByRole('region', { name: 'Conferências da conexão' })).toBeInTheDocument();
    });
  });

  it(
    'AWS: "Conectar com AWS" baixa o arquivo, abre o console e a tela acompanha a API até a descoberta',
    async () => {
      objectUrls = stubObjectUrls();
      const downloads: string[] = [];
      vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
        if (this.download) downloads.push(this.download);
      });
      const opened = vi.spyOn(window, 'open').mockReturnValue(null);
      renderAt('/cadastros/contas');
      await userEvent.click(await screen.findByRole('button', { name: 'Cadastrar conta' }));
      const sheet = await screen.findByRole('dialog', { name: 'Cadastrar conta' });
      await userEvent.type(within(sheet).getByLabelText('ID da conta AWS'), '135792468024');
      await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
      await within(sheet).findByRole('region', { name: 'Conectar a conta 135792468024' });
      // O cadastro não relê a conta: abre o detalhe pela tabela, que acompanha a conexão.
      await userEvent.keyboard('{Escape}');
      const row = await screen.findByRole('button', { name: (name) => name.includes('135792468024') });
      await userEvent.click(row);
      const detail = await screen.findByRole('dialog', { name: 'Conta AWS 135792468024' });
      const button = await within(detail).findByRole('button', { name: 'Conectar com AWS' });
      await waitFor(() => expect(button).toBeEnabled());
      await userEvent.click(button);
      expect(downloads).toEqual(['verax-control-reader-135792468024.yaml']);
      expect(opened).toHaveBeenCalledTimes(1);
      // A espera vem da API: os passos, o aviso e o selo da conta.
      expect(await within(detail).findByRole('region', { name: 'Crie a pilha na AWS' })).toHaveTextContent(
        /Tempo restante para criar a pilha: (1 h|59 min)/,
      );
      const status = within(detail).getByRole('region', { name: 'Situação da conexão' });
      expect(within(status).getByRole('status')).toHaveTextContent('Aguardando autorização na AWS');
      expect(within(detail).getByText('Conexão').nextElementSibling).toHaveTextContent(
        'Verificando: o Verax está entrando no papel de leitura da conta.',
      );
      // A tela relê o estado a cada 5 s: o "worker" da demonstração acha o papel, e a descoberta começa sozinha.
      await waitFor(
        () =>
          expect(within(status).getByRole('status')).toHaveTextContent(
            /Autenticação validada|Descoberta em andamento|Nenhuma fonte na leitura/,
          ),
        { timeout: 15_000 },
      );
      expect(within(detail).queryByRole('region', { name: 'Crie a pilha na AWS' })).not.toBeInTheDocument();
      await waitFor(
        () => expect(within(detail).getByText('Conexão').nextElementSibling).toHaveTextContent(/^Conectada/),
        { timeout: 10_000 },
      );
      expect(within(detail).getByRole('region', { name: 'Pilha na AWS' })).toHaveTextContent(
        'versão 6 (atual)',
      );
    },
    AWS_CHECK_TIMEOUT,
  );

  it(
    'AWS: a AWS recusou a entrada no papel: o erro diz o que conferir, e a nova verificação também',
    async () => {
      renderAt(`/cadastros/contas?conta=${DEMO_AWS_HOMOLOGACAO_ID}`);
      const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaHomologacao}` });
      const status = await within(sheet).findByRole('region', { name: 'Situação da conexão' });
      expect(within(status).getByRole('status')).toHaveTextContent('Desconectada');
      const checks = within(sheet).getByRole('region', { name: 'Conferências da conexão' });
      expect(
        within(checks).getByText(
          /^A AWS recusou a entrada no papel\. Confira se a pilha verax-control-reader/,
        ),
      ).toBeInTheDocument();
      await userEvent.click(within(status).getByRole('button', { name: 'Verificar conexão' }));
      expect(await within(status).findByRole('button', { name: 'Verificando…' })).toBeDisabled();
      expect(within(status).getByRole('status')).toHaveTextContent('ele tenta de novo por até 10 minutos');
      expect(
        await within(checks).findByText(/^A AWS recusou a entrada no papel/, undefined, { timeout: 12_000 }),
      ).toBeInTheDocument();
      expect(within(status).getByRole('button', { name: 'Verificar conexão' })).toBeEnabled();
    },
    AWS_CHECK_TIMEOUT,
  );

  it('AWS: quem só lê vê a situação e as fontes, sem conectar, verificar, autorizar nem revogar', async () => {
    renderAt(`/cadastros/contas?conta=${DEMO_AWS_ALFA_ID}`, { me: demoMe('leitura') });
    const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaProducao}` });
    // Nenhuma aba oferece as ações de quem administra.
    const tabs = await within(sheet).findAllByRole('tab');
    expect(tabs.length).toBeGreaterThan(4);
    for (const tab of tabs) {
      await userEvent.click(tab);
      expect(
        within(sheet).queryByRole('button', {
          name: /Verificar|Conectar|Autorizar|Remover da leitura|Voltar a ler|Descobrir/,
        }),
      ).toBeNull();
    }
    await showTab(sheet, 'Conexão e pilha');
    const status = await within(sheet).findByRole('region', { name: 'Situação da conexão' });
    expect(within(status).getByText('Quem administra as contas pede a verificação.')).toBeInTheDocument();
    await showTab(sheet, 'Fora da leitura');
    expect(within(sheet).getByRole('region', { name: 'Fontes de log' })).toHaveTextContent(
      'Quem administra as contas põe e tira as fontes da leitura.',
    );
    await showTab(sheet, 'Fontes lidas');
    expect(within(sheet).getByRole('region', { name: 'Fontes autorizadas' })).toBeInTheDocument();
  });

  it('AWS: o nó que não informa o ID da conta de serviço nem o IP: a tela pede à Verax, sem arquivo quebrado', async () => {
    const created = '2026-11-01T00:00:00.000Z';
    const lonely = cloudAccountSchema.parse({
      id: '018f2c1e-0000-7000-8000-0000000c0fff',
      provider: 'aws',
      accountId: '999988887777',
      regions: ['us-east-1'],
      readerRoleArn: awsReaderRoleArn('999988887777'),
      nodeServiceAccountId: null,
      webIdentityAudience: AWS_READER_AUDIENCE,
      buckets: { cloudtrail: null, guardduty: null, waf: null },
      pubsubSubscription: null,
      sinkTopic: null,
      sinkWriterIdentity: null,
      zones: [],
      keyStatus: null,
      egressIps: [],
      status: 'active',
      connection: 'waiting',
      connectionError: null,
      checkRequestedAt: null,
      ingestFrom: null,
      lastCollectedAt: null,
      lastEventAt: null,
      createdAt: created,
      updatedAt: created,
    });
    renderAt(`/cadastros/contas?conta=${lonely.id}`, undefined, undefined, [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: [lonely], page: 1, pageSize: 20, total: 1 }),
      ),
      ...onboardingApi(lonely, onboardingFixture(lonely.id, 'not_started')).handlers,
    ]);
    const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988887777' });
    const connect = await within(sheet).findByRole('region', { name: 'Conectar a conta 999988887777' });
    expect(await within(connect).findByRole('alert')).toHaveTextContent(
      'Peça à Verax antes de criar a pilha.',
    );
    expect(within(connect).queryByRole('button', { name: 'Conectar com AWS' })).not.toBeInTheDocument();
    expect(within(connect).getByRole('link', { name: /CloudFormation/ })).toHaveAttribute(
      'href',
      'https://console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create',
    );
    expect(
      within(connect).getByText('Este nó ainda não informa o ID. Peça à Verax antes de criar a pilha.'),
    ).toBeInTheDocument();
    expect(
      within(connect).getByText('Este nó ainda não informa o IP. Peça à Verax antes de criar a pilha.'),
    ).toBeInTheDocument();
    const command = within(connect).getByText(/^aws cloudformation deploy/);
    expect(command).toHaveTextContent('NodeServiceAccountId=ID_DA_CONTA_DE_SERVICO_DO_NO');
    expect(command).toHaveTextContent('NodeEgressIps=IP_DE_SAIDA_DO_NO/32');
    // A primeira conexão continua guiada numa página só, sem abas (E-04).
    expect(within(sheet).queryByRole('tablist')).not.toBeInTheDocument();
    // Sem bucket cadastrado, o "Avançado" fica fechado.
    expect(
      within(sheet).getByText('Avançado: buckets fora do padrão', { selector: 'summary' }).closest('details'),
    ).not.toHaveAttribute('open');
  });

  it('AWS no nó na AWS: com o papel do nó e o ExternalId, o "Conectar com AWS" sai ligado, sem pedir à Verax', async () => {
    const created = '2026-11-01T00:00:00.000Z';
    // Valores fictícios: a conta de documentação no papel do nó e um ExternalId de exemplo.
    const onAws = cloudAccountSchema.parse({
      id: '018f2c1e-0000-7000-8000-0000000c0ffe',
      provider: 'aws',
      accountId: '999988887766',
      regions: ['us-east-1'],
      readerRoleArn: awsReaderRoleArn('999988887766'),
      nodeServiceAccountId: null,
      nodeRoleArn: 'arn:aws:iam::222222222222:role/verax/nodes/verax-node-cliente-a',
      externalId: 'verax-cliente-a-0000000001',
      webIdentityAudience: AWS_READER_AUDIENCE,
      buckets: { cloudtrail: null, guardduty: null, waf: null },
      pubsubSubscription: null,
      sinkTopic: null,
      sinkWriterIdentity: null,
      zones: [],
      keyStatus: null,
      egressIps: ['203.0.113.10/32'],
      status: 'active',
      connection: 'waiting',
      connectionError: null,
      checkRequestedAt: null,
      ingestFrom: null,
      lastCollectedAt: null,
      lastEventAt: null,
      createdAt: created,
      updatedAt: created,
    });
    renderAt(`/cadastros/contas?conta=${onAws.id}`, undefined, undefined, [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: [onAws], page: 1, pageSize: 20, total: 1 }),
      ),
      ...onboardingApi(onAws, onboardingFixture(onAws.id, 'not_started')).handlers,
    ]);
    const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988887766' });
    const connect = await within(sheet).findByRole('region', { name: 'Conectar a conta 999988887766' });
    await waitFor(() =>
      expect(within(connect).getByRole('button', { name: 'Conectar com AWS' })).toBeEnabled(),
    );
    expect(within(connect).queryByRole('alert')).not.toBeInTheDocument();
    expect(connect).not.toHaveTextContent('Peça à Verax antes de criar a pilha.');
    expect(connect).not.toHaveTextContent('conta de serviço');
    const command = within(connect).getByText(/^aws cloudformation deploy/);
    expect(command).toHaveTextContent(`NodeRoleArn=${onAws.nodeRoleArn}`);
    expect(command).toHaveTextContent(`ExternalId=${onAws.externalId}`);
  });

  describe('AWS (PR-V5): avisos e erros da conferência do worker', () => {
    const created = '2026-11-01T00:00:00.000Z';
    /** Uma conta AWS já verificada, com o estado da conexão dado. */
    const awsAccount = (id: string, accountId: string, connection: string, connectionError: string) =>
      cloudAccountSchema.parse({
        id,
        provider: 'aws',
        accountId,
        regions: ['sa-east-1'],
        readerRoleArn: awsReaderRoleArn(accountId),
        nodeServiceAccountId: DEMO_NODE_SERVICE_ACCOUNT_ID,
        webIdentityAudience: AWS_READER_AUDIENCE,
        buckets: {
          cloudtrail: `trilha-${accountId}`,
          guardduty: null,
          waf: `aws-waf-logs-loja-${accountId}`,
        },
        pubsubSubscription: null,
        sinkTopic: null,
        sinkWriterIdentity: null,
        zones: [],
        keyStatus: null,
        egressIps: [],
        status: 'active',
        connection,
        connectionError,
        checkRequestedAt: null,
        ingestFrom: '2026-10-31',
        lastCollectedAt: null,
        lastEventAt: null,
        createdAt: created,
        updatedAt: created,
      });
    type DemoAccount = ReturnType<typeof awsAccount>;
    /** A lista com a conta, e o estado do onboarding que a API daria para ela. */
    const listing = (account: DemoAccount, onboarding: Parameters<typeof onboardingFixture>[2] = {}) => [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: [account], page: 1, pageSize: 20, total: 1 }),
      ),
      ...onboardingApi(account, onboardingFixture(account.id, 'collecting', onboarding)).handlers,
    ];
    const trail = (account: DemoAccount) => legacySourceFixture(account.buckets.cloudtrail ?? '');

    it('conectada com aviso: o que conferir e que a coleta continua, com o tipo do aviso no detalhe', async () => {
      const warned = awsAccount(
        '018f2c1e-0000-7000-8000-0000000c0ffe',
        '999988887777',
        'connected',
        'excess_permissions',
      );
      renderAt(
        `/cadastros/contas?conta=${warned.id}&aba=conexao`,
        undefined,
        undefined,
        listing(warned, {
          sources: [trail(warned)],
          checks: checksFixture({
            assume_role: { status: 'ok', code: 'excess_permissions' },
            identity: { status: 'ok' },
            template: { status: 'ok' },
            discovery: { status: 'ok' },
          }),
        }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988887777' });
      const status = await within(sheet).findByRole('region', { name: 'Situação da conexão' });
      // Conectada e coletando, mas com um aviso: o selo não é o do "tudo certo".
      expect(within(status).getByRole('status')).toHaveTextContent('Coletando eventos, com pendências');
      // A aba aberta (a visão geral também resume a conferência, com o mesmo texto).
      const panel = within(sheet).getByRole('tabpanel');
      expect(
        within(panel).getByText(/Aviso: O papel verax-control-reader tem permissão além da leitura/),
      ).toHaveTextContent('A coleta continua.');
      expect(within(sheet).getByText(/^A última leitura deu certo./)).toHaveTextContent(
        'Tipo do aviso: excess_permissions.',
      );
    });

    it("aviso da coleta do nó (PR-V4'): ao lado da conexão e à parte dela, sem apagar o aviso da conferência", async () => {
      const both = {
        ...awsAccount(
          '018f2c1e-0000-7000-8000-0000000c0ffc',
          '999988885555',
          'connected',
          'trail_not_logging',
        ),
        collectionError: 'wazuh_apply_failed' as const,
      };
      renderAt(
        `/cadastros/contas?conta=${both.id}&aba=conexao`,
        undefined,
        undefined,
        listing(both, {
          state: 'ingestion_failure',
          sources: [authorizedSourceFixture('guardduty', 'collecting')],
          checks: checksFixture({
            assume_role: { status: 'ok', code: 'trail_not_logging' },
            collector_config: { status: 'failed', code: 'wazuh_apply_failed' },
          }),
        }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988885555' });
      // A conexão segue conectada, com o aviso dela (a trilha).
      expect(within(sheet).getByText(/^A última leitura deu certo./)).toHaveTextContent(
        'Tipo do aviso: trail_not_logging.',
      );
      // A coleta do nó, numa linha própria, com o que fazer e o código.
      expect(within(sheet).getByText('Coleta no nó')).toBeInTheDocument();
      expect(
        within(sheet).getByText(/^O nó não conseguiu aplicar a configuração nova da coleta.*Tipo do aviso/),
      ).toHaveTextContent('É do nó, não desta conta: fale com a Verax. Tipo do aviso: wazuh_apply_failed.');
      // E a conferência dos coletores diz o mesmo, no estado da conta.
      const status = await within(sheet).findByRole('region', { name: 'Situação da conexão' });
      expect(within(status).getByRole('status')).toHaveTextContent('Falha de ingestão');
      expect(
        within(within(sheet).getByRole('list', { name: 'Conferências da conexão' }))
          .getByText(/^Configuração dos coletores/)
          .closest('li'),
      ).toHaveTextContent('É do nó, não desta conta: fale com a Verax.');
    });

    it('sem aviso da coleta, a linha da coleta no nó não aparece', async () => {
      const clean = {
        ...awsAccount(
          '018f2c1e-0000-7000-8000-0000000c0ffb',
          '999988884444',
          'connected',
          'trail_not_logging',
        ),
        connectionError: null,
        collectionError: null,
      };
      renderAt(`/cadastros/contas?conta=${clean.id}&aba=conexao`, undefined, undefined, listing(clean));
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988884444' });
      await within(sheet).findByRole('region', { name: 'Situação da conexão' });
      expect(within(sheet).queryByText('Coleta no nó')).not.toBeInTheDocument();
    });

    it('muitas fontes lidas: "Ver na tabela" abre a aba "Fontes lidas" na página da fonte, que fica marcada', async () => {
      const busy = {
        ...awsAccount(
          '018f2c1e-0000-7000-8000-0000000c0ffa',
          '999988883333',
          'connected',
          'trail_not_logging',
        ),
        connectionError: null,
        collectionError: null,
      };
      // 40 grupos lidos; o 37º parou: é o único que pede atenção, e está na segunda página (25 por página).
      const sources = Array.from({ length: 40 }, (_, index) => {
        const name = `/app/grupo-${String(index + 1).padStart(2, '0')}`;
        return index === 36
          ? authorizedSourceFixture('cloudwatch_log_group', 'stalled', { name, stateCode: 'no_progress' })
          : authorizedSourceFixture('cloudwatch_log_group', 'collecting', { name });
      });
      const router = renderAt(
        `/cadastros/contas?conta=${busy.id}`,
        undefined,
        undefined,
        listing(busy, { sources }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988883333' });
      const overview = await within(sheet).findByRole('region', { name: 'Visão geral da conta' });
      const item = within(overview)
        .getAllByRole('listitem')
        .find((candidate) => candidate.textContent?.includes('grupo-37')) as HTMLElement;
      await userEvent.click(within(item).getByRole('link', { name: 'Ver na tabela' }));
      await waitFor(() =>
        expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Fontes lidas'),
      );
      expect(router.state.location.search).toContain('aba=fontes');
      const monitor = within(sheet).getByRole('region', { name: 'Fontes autorizadas' });
      const row = (await within(monitor).findByRole('rowheader', { name: /grupo-37/ })).closest('tr');
      expect(row).toHaveTextContent('Apontada pela conferência');
      expect(within(monitor).getByRole('navigation', { name: 'Paginação' })).toHaveTextContent('26–40 de 40');
      window.location.hash = '';
    });

    it('muitas fontes lidas: o endereço com a linha de uma fonte abre a aba e a página dela ao abrir a conta', async () => {
      const busy = {
        ...awsAccount(
          '018f2c1e-0000-7000-8000-0000000c0ff9',
          '999988882222',
          'connected',
          'trail_not_logging',
        ),
        connectionError: null,
        collectionError: null,
      };
      const sources = Array.from({ length: 40 }, (_, index) =>
        authorizedSourceFixture('cloudwatch_log_group', 'collecting', {
          name: `/app/grupo-${String(index + 1).padStart(2, '0')}`,
        }),
      );
      const target = sources[32];
      if (!target) throw new Error('fonte não criada');
      // O link de fora (um e-mail, um favorito) chega com o `#` da linha; a tabela ainda está na primeira página.
      window.location.hash = `#aws-autorizada-${target.id}`;
      renderAt(`/cadastros/contas?conta=${busy.id}`, undefined, undefined, listing(busy, { sources }));
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988882222' });
      await waitFor(() =>
        expect(within(sheet).getByRole('tab', { selected: true })).toHaveTextContent('Fontes lidas'),
      );
      const monitor = within(sheet).getByRole('region', { name: 'Fontes autorizadas' });
      const row = (await within(monitor).findByRole('rowheader', { name: /grupo-33/ })).closest('tr');
      expect(row).toHaveTextContent('Apontada pela conferência');
      expect(within(monitor).getByRole('navigation', { name: 'Paginação' })).toHaveTextContent('26–40 de 40');
      window.location.hash = '';
    });

    it('erro de bucket: a fonte do bucket cadastrado diz de qual é o bucket e o que conferir', async () => {
      const broken = awsAccount(
        '018f2c1e-0000-7000-8000-0000000c0ffd',
        '999988886666',
        'error',
        'bucket_denied:waf',
      );
      const bucket = broken.buckets.waf ?? '';
      renderAt(
        `/cadastros/contas?conta=${broken.id}&aba=fontes`,
        undefined,
        undefined,
        listing(broken, {
          state: 'permission_error',
          sources: [
            legacySourceFixture(bucket, {
              kind: 'waf',
              state: 'permission_error',
              stateCode: 'bucket_denied',
              permission: 'missing',
              permissionDetail: 'bucket_denied',
              details: { bucket, legacySource: 'waf' },
            }),
          ],
          checks: checksFixture({
            assume_role: { status: 'ok' },
            permission: { status: 'failed', code: 'bucket_denied' },
          }),
        }),
      );
      const sheet = await screen.findByRole('dialog', { name: 'Conta AWS 999988886666' });
      const monitor = await within(sheet).findByRole('region', { name: 'Fontes autorizadas' });
      expect(
        within(monitor).getByText(/^Bucket do WAF: o papel não lista ou não lê os objetos/),
      ).toHaveTextContent('Corrija e clique em Verificar conexão.');
      await showTab(sheet, 'Conexão e pilha');
      expect(
        within(within(sheet).getByRole('tabpanel')).getByText(
          /A última conferência do papel de leitura falhou/,
        ),
      ).toHaveTextContent('Tipo do erro: bucket_denied:waf.');
      expect(
        within(within(sheet).getByRole('region', { name: 'Situação da conexão' })).getByRole('status'),
      ).toHaveTextContent('Erro de permissão');
    });
  });

  it('selo da conexão: Conectada, Erro ou Aguardando; o detalhe mostra a última coleta e o tipo do erro', async () => {
    renderAt('/cadastros/contas');
    const rows = await rowsOf('Contas cloud do cliente');
    const rowOf = (id: string) => rows.find((row) => row.textContent?.includes(id)) as HTMLElement;
    // A terceira coluna é a da conexão.
    const badge = (id: string) => within(rowOf(id)).getAllByRole('cell')[2];
    expect(badge(DEMO_ACCOUNTS.alfaProducao)).toHaveTextContent(/^Conectada/);
    // As leituras da assinatura da GCP da demonstração falham (a coleta parada da Torre).
    expect(badge(DEMO_ACCOUNTS.alfaGcp)).toHaveTextContent(/^Erro/);
    expect(badge(DEMO_ACCOUNTS.alfaHomologacao)).toHaveTextContent(/^Erro/);
    expect(badge(DEMO_ACCOUNTS.alfaCloudflare)).toHaveTextContent(/^Aguardando/);
    // E-08: o motivo curto fica na própria lista, abaixo do selo: o mesmo do detalhe.
    expect(badge(DEMO_ACCOUNTS.alfaHomologacao)).toHaveTextContent(
      'ErroA última conferência do papel de leitura falhou.',
    );
    expect(badge(DEMO_ACCOUNTS.alfaGcp)).toHaveTextContent('ErroA última leitura falhou.');
    expect(badge(DEMO_ACCOUNTS.alfaCloudflare)).toHaveTextContent(
      'AguardandoAguardando a configuração: a conta conecta na primeira leitura bem-sucedida.',
    );

    await userEvent.click(
      within(rowOf(DEMO_ACCOUNTS.alfaHomologacao)).getByRole('button', {
        name: (name) => name.includes(DEMO_ACCOUNTS.alfaHomologacao),
      }),
    );
    const sheet = await screen.findByRole('dialog', { name: `Conta AWS ${DEMO_ACCOUNTS.alfaHomologacao}` });
    expect(within(sheet).getByText(/A última conferência do papel de leitura falhou/)).toHaveTextContent(
      'Tipo do erro: trust_denied.',
    );
    expect(within(sheet).getByText('Última coleta').nextElementSibling).toHaveTextContent('ontem');
    // "Último evento" também é uma coluna da tabela das fontes: aqui, a linha do detalhe da conta.
    expect(within(sheet).getByText('Último evento', { selector: 'dt' }).nextElementSibling).toHaveTextContent(
      'ontem',
    );
  });

  describe('E-08: fontes que pedem atenção na lista', () => {
    const attentionUrl = `${API_URL}/v1/cloud-accounts/source-attention`;
    const cellOf = async (id: string) => {
      const rows = await rowsOf('Contas cloud do cliente');
      const row = rows.find((candidate) => candidate.textContent?.includes(id)) as HTMLElement;
      return within(row).getAllByRole('cell')[2] as HTMLElement;
    };

    it('a conta AWS conectada diz quantas fontes autorizadas pedem atenção', async () => {
      renderAt('/cadastros/contas', undefined, undefined, [
        http.get(attentionUrl, () =>
          HttpResponse.json({ items: [{ cloudAccountId: DEMO_AWS_ALFA_ID, sourcesNeedingAttention: 7 }] }),
        ),
      ]);
      await waitFor(async () =>
        expect(await cellOf(DEMO_ACCOUNTS.alfaProducao)).toHaveTextContent(
          'Conectada7 fontes precisam de atenção',
        ),
      );
    });

    it('uma fonte fica no singular; a conta em erro não ganha a contagem, só o motivo', async () => {
      renderAt('/cadastros/contas', undefined, undefined, [
        http.get(attentionUrl, () =>
          HttpResponse.json({
            items: [
              { cloudAccountId: DEMO_AWS_ALFA_ID, sourcesNeedingAttention: 1 },
              { cloudAccountId: DEMO_AWS_HOMOLOGACAO_ID, sourcesNeedingAttention: 3 },
            ],
          }),
        ),
      ]);
      await waitFor(async () =>
        expect(await cellOf(DEMO_ACCOUNTS.alfaProducao)).toHaveTextContent(
          'Conectada1 fonte precisa de atenção',
        ),
      );
      expect(await cellOf(DEMO_ACCOUNTS.alfaHomologacao)).not.toHaveTextContent('precisam de atenção');
    });

    it('num nó de antes (404), a lista mostra só o selo e o motivo, como no detalhe', async () => {
      renderAt('/cadastros/contas', undefined, undefined, [
        http.get(attentionUrl, () => HttpResponse.json({ title: 'Não encontrado' }, { status: 404 })),
      ]);
      expect(await cellOf(DEMO_ACCOUNTS.alfaProducao)).toHaveTextContent(/^Conectada$/);
      expect(await cellOf(DEMO_ACCOUNTS.alfaHomologacao)).toHaveTextContent(
        'ErroA última conferência do papel de leitura falhou.',
      );
    });
  });

  it('GCP: conecta quando o primeiro evento chega; trocar a assinatura volta para Aguardando', async () => {
    renderAt('/cadastros/contas');
    const row = (await rowsOf('Contas cloud do cliente')).find((candidate) =>
      candidate.textContent?.includes(DEMO_ACCOUNTS.alfaGcp),
    ) as HTMLElement;
    await userEvent.click(
      within(row).getByRole('button', { name: (name) => name.includes(DEMO_ACCOUNTS.alfaGcp) }),
    );
    const sheet = await screen.findByRole('dialog', { name: `Projeto da GCP ${DEMO_ACCOUNTS.alfaGcp}` });
    // As leituras da assinatura da demonstração falham há 3 horas (a coleta parada da Torre).
    expect(within(sheet).getByText(/^A última leitura falhou\./)).toHaveTextContent('PermissionDenied');
    // A GCP entrega por evento: a leitura vazia da assinatura não conecta a conta.
    expect(within(sheet).getByText(/Conectada" quando o primeiro evento chegar/)).toBeInTheDocument();
    const field = within(sheet).getByLabelText('Assinatura do Pub/Sub');
    await userEvent.clear(field);
    await userEvent.type(field, 'verax-logs-nova');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Salvar assinatura' }));
    expect(
      await within(sheet).findByText(
        'Aguardando a configuração: a conta conecta quando o primeiro evento chegar.',
      ),
    ).toBeInTheDocument();
    expect(within(sheet).getByText('Conexão').nextElementSibling).toHaveTextContent(/^Aguardando/);
  });

  it('conta já cadastrada (em qualquer cliente) é recusada pela API, com a mensagem', async () => {
    renderAt('/cadastros/contas');
    await userEvent.click(await screen.findByRole('button', { name: 'Cadastrar conta' }));
    const sheet = await screen.findByRole('dialog');
    await userEvent.type(within(sheet).getByLabelText('ID da conta AWS'), DEMO_ACCOUNTS.beta);
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(await within(sheet).findByRole('alert')).toBeInTheDocument();
  });

  it('projeto da GCP: sem papel nem valores da AWS; o comando do sink aponta para o tópico do nó, sem dar acesso à Verax', async () => {
    renderAt('/cadastros/contas');
    // Projeto de cliente: a assinatura fica no projeto do nó e aparece pelo nome completo.
    const gcpRow = (await rowsOf('Contas cloud do cliente')).find((candidate) =>
      candidate.textContent?.includes(DEMO_ACCOUNTS.alfaGcp),
    ) as HTMLElement;
    expect(gcpRow).toHaveTextContent(
      `projects/verax-nos-demo/subscriptions/verax-demo-security-${DEMO_ACCOUNTS.alfaGcp}`,
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Cadastrar conta' }));
    const sheet = await screen.findByRole('dialog', { name: 'Cadastrar conta' });
    await userEvent.selectOptions(within(sheet).getByLabelText('Provedor'), 'gcp');
    expect(within(sheet).queryByLabelText('Regiões monitoradas')).not.toBeInTheDocument();
    await userEvent.type(within(sheet).getByLabelText('ID do projeto da GCP'), '123456789012');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(within(sheet).getByLabelText('ID do projeto da GCP')).toHaveAccessibleDescription(
      /ID de projeto da GCP inválido/,
    );
    await userEvent.clear(within(sheet).getByLabelText('ID do projeto da GCP'));
    await userEvent.type(within(sheet).getByLabelText('ID do projeto da GCP'), 'cliente-soc-prod');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(await within(sheet).findByRole('status')).toHaveTextContent(
      'Projeto da GCP cliente-soc-prod cadastrado. Falta configurar a leitura no nó.',
    );
    expect(
      within(sheet).getByRole('heading', { name: 'Leitura do projeto cliente-soc-prod' }),
    ).toBeInTheDocument();
    // O comando só cria o sink no projeto do cliente, apontando para o tópico do nó; nada de papel para a Verax.
    const command = within(sheet).getByText(/^gcloud logging sinks create/);
    expect(command).toHaveTextContent(`pubsub.googleapis.com/${DEMO_SINK_TOPIC_PREFIX}cliente-soc-prod`);
    expect(command).toHaveTextContent('--project=cliente-soc-prod');
    expect(command).toHaveTextContent('log_id("cloudaudit.googleapis.com/activity")');
    expect(command).not.toHaveTextContent('AND NOT');
    expect(within(sheet).getByText(/^gcloud logging sinks describe/)).toHaveTextContent(
      '--project=cliente-soc-prod',
    );
    expect(within(sheet).getByText(/nenhuma chave de conta de serviço é criada/)).toBeInTheDocument();
    // Um projeto da própria Verax, com o sink criado pelo Terraform, não pode ganhar um segundo sink pelo comando.
    expect(
      within(sheet).getByText(/o sink já existe, criado pelo Terraform: não rode o comando/),
    ).toBeInTheDocument();
    expect(within(sheet).queryByText(/revisor de segurança/)).not.toBeInTheDocument();
    expect(within(sheet).queryByRole('link', { name: /Baixar o template/ })).not.toBeInTheDocument();
    expect(within(sheet).queryByText('Papel de leitura')).not.toBeInTheDocument();
  });

  it('projeto da GCP: o admin cola a identidade do sink (como o gcloud mostra); a inválida é recusada', async () => {
    renderAt('/cadastros/contas');
    await userEvent.click(await screen.findByRole('button', { name: 'Cadastrar conta' }));
    const sheet = await screen.findByRole('dialog', { name: 'Cadastrar conta' });
    await userEvent.selectOptions(within(sheet).getByLabelText('Provedor'), 'gcp');
    await userEvent.type(within(sheet).getByLabelText('ID do projeto da GCP'), 'cliente-loja-prod');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    const field = await within(sheet).findByLabelText('Identidade do sink');
    // Uma conta de serviço comum não é a identidade de um sink.
    await userEvent.type(field, 'serviceAccount:coletor@cliente-loja-prod.iam.gserviceaccount.com');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Salvar identidade' }));
    expect(field).toHaveAccessibleDescription(/identidade do sink inválida/);
    // Colada do aviso do gcloud, entre crases: vira a forma completa.
    await userEvent.clear(field);
    await userEvent.type(
      field,
      '`serviceAccount:service-210987654321@gcp-sa-logging.iam.gserviceaccount.com`',
    );
    await userEvent.click(within(sheet).getByRole('button', { name: 'Salvar identidade' }));
    expect(
      await within(sheet).findByText('Identidade salva. A Verax libera a publicação no tópico só para ela.'),
    ).toBeInTheDocument();
    expect(field).toHaveValue('serviceAccount:service-210987654321@gcp-sa-logging.iam.gserviceaccount.com');
  });

  it('projeto da GCP: quem só lê vê o comando e a identidade, sem o campo', async () => {
    renderAt('/cadastros/contas', { me: demoMe('leitura') });
    const row = (await rowsOf('Contas cloud do cliente')).find((candidate) =>
      candidate.textContent?.includes(DEMO_ACCOUNTS.alfaGcp),
    ) as HTMLElement;
    await userEvent.click(
      within(row).getByRole('button', { name: (name) => name.includes(DEMO_ACCOUNTS.alfaGcp) }),
    );
    const sheet = await screen.findByRole('dialog', { name: `Projeto da GCP ${DEMO_ACCOUNTS.alfaGcp}` });
    expect(within(sheet).getByText(/^gcloud logging sinks create/)).toHaveTextContent(
      `${DEMO_SINK_TOPIC_PREFIX}${DEMO_ACCOUNTS.alfaGcp}`,
    );
    expect(
      within(sheet).getByText('serviceAccount:service-123456789012@gcp-sa-logging.iam.gserviceaccount.com'),
    ).toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Identidade do sink')).not.toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Assinatura do Pub/Sub')).not.toBeInTheDocument();
  });

  it('Cloudflare com o token recusado pelo coletor: o detalhe explica o erro e diz que a coleta parou', async () => {
    const accounts = [...demoAdminStore().accounts.values()].flat();
    const cloudflare = accounts.find((account) => account.accountId === DEMO_ACCOUNTS.alfaCloudflare);
    if (!cloudflare) throw new Error('a conta do Cloudflare da demonstração sumiu');
    const failing = { ...cloudflare, connection: 'error' as const, connectionError: 'credential_rejected' };
    renderAt('/cadastros/contas', undefined, undefined, [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: [failing], page: 1, pageSize: 20, total: 1 }),
      ),
    ]);
    const [row] = await rowsOf('Contas cloud do cliente');
    expect(row).toHaveTextContent('Erro');
    await userEvent.click(
      within(row as HTMLElement).getByRole('button', {
        name: (name) => name.includes(DEMO_ACCOUNTS.alfaCloudflare),
      }),
    );
    const sheet = await screen.findByRole('dialog', {
      name: `Conta do Cloudflare ${DEMO_ACCOUNTS.alfaCloudflare}`,
    });
    expect(within(sheet).getByText(/A última leitura falhou/)).toHaveTextContent(
      'A última leitura falhou. O Cloudflare recusou o token (inválido ou revogado). A coleta está parada até um token válido ser colado abaixo. Tipo do erro: credential_rejected.',
    );
  });

  it('conta cadastrada pela Verax: o selo na tabela e no detalhe; a fonte e o monitoramento desligados, a credencial não', async () => {
    const accounts = [...demoAdminStore().accounts.values()].flat();
    const cloudflare = accounts.find((account) => account.accountId === DEMO_ACCOUNTS.alfaCloudflare);
    const aws = accounts.find((account) => account.id === DEMO_AWS_ALFA_ID);
    if (!cloudflare || !aws) throw new Error('as contas da demonstração sumiram');
    const managed = [
      { ...cloudflare, managedBy: 'verax' as const },
      { ...aws, managedBy: 'verax' as const },
    ];
    renderAt('/cadastros/contas', undefined, undefined, [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: managed, page: 1, pageSize: 20, total: 2 }),
      ),
    ]);
    const rows = await rowsOf('Contas cloud do cliente');
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row).toHaveTextContent('Cadastrada pela Verax');

    await userEvent.click(
      within(rows[0] as HTMLElement).getByRole('button', {
        name: (name) => name.includes(DEMO_ACCOUNTS.alfaCloudflare),
      }),
    );
    const sheet = await screen.findByRole('dialog', {
      name: `Conta do Cloudflare ${DEMO_ACCOUNTS.alfaCloudflare}`,
    });
    expect(
      within(sheet).getByText(/peça à Verax para alterar a fonte ou o monitoramento/),
    ).toBeInTheDocument();
    expect(within(sheet).getByLabelText('Zonas monitoradas')).toBeDisabled();
    expect(within(sheet).getByRole('button', { name: 'Salvar zonas' })).toBeDisabled();
    expect(within(sheet).getByRole('button', { name: 'Desativar monitoramento' })).toBeDisabled();
    // A credencial continua com o cliente: trocar e remover o token seguem disponíveis.
    expect(within(sheet).getByRole('button', { name: /Trocar/ })).toBeEnabled();
  });

  it('conta cadastrada pela Verax na AWS: os buckets só leitura; verificar, descobrir e autorizar continuam com o cliente', async () => {
    const accounts = [...demoAdminStore().accounts.values()].flat();
    const aws = accounts.find((account) => account.id === DEMO_AWS_ALFA_ID);
    if (!aws) throw new Error('a conta AWS da demonstração sumiu');
    renderAt('/cadastros/contas', undefined, undefined, [
      http.get(`${API_URL}/v1/cloud-accounts`, () =>
        HttpResponse.json({ items: [{ ...aws, managedBy: 'verax' }], page: 1, pageSize: 20, total: 1 }),
      ),
    ]);
    const [row] = await rowsOf('Contas cloud do cliente');
    await userEvent.click(
      within(row as HTMLElement).getByRole('button', { name: (name) => name.includes(aws.accountId) }),
    );
    const sheet = await screen.findByRole('dialog', { name: (name) => name.includes(aws.accountId) });
    expect(within(sheet).getByText('Cadastrada pela Verax')).toBeInTheDocument();
    await showTab(sheet, 'Avançado');
    expect(within(sheet).getByText('A Verax altera os buckets desta conta.')).toBeInTheDocument();
    expect(within(sheet).queryByRole('button', { name: /Salvar buckets/ })).not.toBeInTheDocument();
    expect(within(sheet).getByRole('button', { name: 'Desativar monitoramento' })).toBeDisabled();
    // O cadastro é da Verax; a conexão, a descoberta e a autorização das fontes são do cliente.
    await showTab(sheet, 'Conexão e pilha');
    expect(await within(sheet).findByRole('button', { name: 'Verificar conexão' })).toBeEnabled();
    expect(within(sheet).getByRole('button', { name: 'Descobrir de novo' })).toBeEnabled();
    await showTab(sheet, 'Fora da leitura');
    const sources = within(sheet).getByRole('region', { name: 'Fontes de log' });
    const [choice] = within(sources).getAllByRole('checkbox');
    await userEvent.click(choice as HTMLElement);
    expect(within(sources).getByRole('button', { name: 'Autorizar selecionadas (1)' })).toBeEnabled();
    await showTab(sheet, 'Fontes lidas');
    expect(within(sheet).getAllByRole('button', { name: /^Remover da leitura: / }).length).toBeGreaterThan(0);
  });

  it('Cloudflare: zonas na tabela; o token guardado aparece só pelo fim do ID; as zonas mudam no detalhe', async () => {
    renderAt('/cadastros/contas');
    const row = (await rowsOf('Contas cloud do cliente')).find((candidate) =>
      candidate.textContent?.includes(DEMO_ACCOUNTS.alfaCloudflare),
    ) as HTMLElement;
    expect(row).toHaveTextContent('loja-alfa.example');
    expect(row).toHaveTextContent('Aguardando');
    await userEvent.click(
      within(row).getByRole('button', { name: (name) => name.includes(DEMO_ACCOUNTS.alfaCloudflare) }),
    );
    const sheet = await screen.findByRole('dialog', {
      name: `Conta do Cloudflare ${DEMO_ACCOUNTS.alfaCloudflare}`,
    });
    expect(within(sheet).getByText(/fica\s+cifrado no cofre do nó/)).toBeInTheDocument();
    expect(within(sheet).queryByText('Papel de leitura')).not.toBeInTheDocument();
    const zones = within(sheet).getByLabelText('Zonas monitoradas');
    await userEvent.clear(zones);
    await userEvent.type(zones, 'loja-alfa.example, https://errado');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Salvar zonas' }));
    expect(zones).toHaveAccessibleDescription(/zona inválida/);
    await userEvent.clear(zones);
    await userEvent.type(zones, 'loja-alfa.example, api.loja-alfa.example');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Salvar zonas' }));
    // O detalhe relê a conta depois de salvar (a tabela fica fora da árvore enquanto o painel modal está aberto).
    expect(await within(sheet).findByText('loja-alfa.example, api.loja-alfa.example')).toBeInTheDocument();
  });

  it('Cloudflare: o link cria um token de conta só de leitura, e o filtro de IP recomendado é o IP de saída do nó', async () => {
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`);
    const sheet = await screen.findByRole('dialog', {
      name: `Conta do Cloudflare ${DEMO_ACCOUNTS.alfaCloudflare}`,
    });
    const link = within(sheet).getByRole('link', { name: /criar o token no Cloudflare/ });
    const url = new URL(link.getAttribute('href') ?? '');
    expect(url.origin).toBe('https://dash.cloudflare.com');
    expect(url.searchParams.get('to')).toBe('/:account/api-tokens');
    const permissions = JSON.parse(url.searchParams.get('permissionGroupKeys') ?? '[]') as { type: string }[];
    expect(permissions.length).toBeGreaterThan(0);
    expect(permissions.every((permission) => permission.type === 'read')).toBe(true);
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    expect(within(sheet).getByText('Conta · Account Settings · Read')).toBeInTheDocument();
    expect(within(sheet).getByText(DEMO_EGRESS_IPS.join(', '))).toBeInTheDocument();
  });

  it('Cloudflare: o cartão mostra o token guardado pelo fim do ID, a validade e o aviso de 14 dias', async () => {
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`);
    const card = await screen.findByRole('group', { name: 'Token de API guardado' });
    expect(within(card).getByText(`…${DEMO_CLOUDFLARE_TOKEN_SUFFIX}`)).toBeInTheDocument();
    expect(within(card).getByText('Vence em breve')).toBeInTheDocument();
    expect(within(card).getByText(/^vence em \d{2}\/\d{2}\/\d{4}$/)).toBeInTheDocument();
    expect(within(card).getByText(/O token vence em 9 dias/)).toBeInTheDocument();
    // Não há como ver o token: nenhum campo com valor, nenhum botão de mostrar.
    expect(within(card).queryByRole('textbox')).not.toBeInTheDocument();
    expect(within(card).queryByLabelText('Token de API do Cloudflare')).not.toBeInTheDocument();
  });

  it('Cloudflare: trocar o token pelo campo de senha; o campo zera no envio, e nada do token fica no cache', async () => {
    const user = userEvent.setup();
    const client = createQueryClient();
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`, undefined, client);
    const card = await screen.findByRole('group', { name: 'Token de API guardado' });
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    const field = within(card).getByLabelText('Token de API do Cloudflare');
    expect(field).toHaveAttribute('type', 'password');
    expect(field).toHaveAttribute('autocomplete', 'off');
    expect(field).toHaveAttribute('spellcheck', 'false');

    // A Global API Key é recusada antes de sair do navegador, com a mensagem própria; o campo zera.
    const globalKey = Array.from(crypto.getRandomValues(new Uint8Array(19)), (byte) =>
      byte.toString(16).padStart(2, '0'),
    )
      .join('')
      .slice(0, 37);
    await user.click(field);
    await user.paste(globalKey);
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    expect(field).toHaveValue('');
    expect(field).toHaveAccessibleDescription(expect.stringContaining(GLOBAL_KEY_REFUSED_MESSAGE));

    // Token gerado na hora, no formato; colado com a quebra de linha que a cópia costuma trazer.
    const token = `cfat_${Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('')}`;
    await user.click(field);
    await user.paste(`${token}\n`);
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    expect(field).toHaveValue('');
    // Primeiro o aviso de conferência, depois a confirmação, os dois anunciados (role=status).
    const saved = await within(card).findByText(
      /Token conferido no Cloudflare e guardado no cofre do nó \(…[0-9a-f]{4}\)/,
    );
    expect(saved).toHaveAttribute('role', 'status');
    await waitFor(() => expect(within(card).getByText('Válido')).toBeInTheDocument());
    expect(within(card).getByText('sem data de vencimento')).toBeInTheDocument();
    expect(within(card).queryByLabelText('Token de API do Cloudflare')).not.toBeInTheDocument();
    expect(within(card).getByText('Token de API guardado')).toHaveFocus();
    // Sem `useMutation`: o cache de mutações não guardou as variáveis, e nenhuma consulta guardou o token.
    expect(client.getMutationCache().getAll()).toEqual([]);
    expect(
      JSON.stringify(
        client
          .getQueryCache()
          .getAll()
          .map((query) => query.state.data),
      ),
    ).not.toContain(token);
    expect(document.body.innerHTML).not.toContain(token);
  });

  it('Cloudflare: remover o token pede confirmação; depois, o campo para colar outro', async () => {
    const user = userEvent.setup();
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`);
    const card = await screen.findByRole('group', { name: 'Token de API guardado' });
    await user.click(within(card).getByRole('button', { name: 'Remover token' }));
    const confirmation = within(card).getByRole('group', { name: 'Confirmação' });
    expect(confirmation).toHaveAccessibleDescription(/A coleta do Cloudflare para/);
    await user.click(within(confirmation).getByRole('button', { name: 'Confirmar remoção' }));
    const sheet = screen.getByRole('dialog');
    const field = await within(sheet).findByLabelText('Token de API do Cloudflare');
    expect(field).toHaveAttribute('type', 'password');
    expect(field).toHaveFocus();
    expect(within(sheet).getByRole('status')).toHaveTextContent(/Token removido do cofre do nó/);
    expect(within(sheet).queryByRole('group', { name: 'Token de API guardado' })).not.toBeInTheDocument();
    expect(within(sheet).getByRole('button', { name: 'Guardar token' })).toBeInTheDocument();
  });

  it('Cloudflare: o Cloudflare fora do ar (503) aparece junto do campo, e dá para tentar de novo', async () => {
    const user = userEvent.setup();
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`);
    const card = await screen.findByRole('group', { name: 'Token de API guardado' });
    server.use(
      http.put(`${API_URL}/v1/cloud-accounts/:id/credential`, () =>
        HttpResponse.json(
          { statusCode: 503, message: 'Serviço temporariamente indisponível' },
          { status: 503 },
        ),
      ),
    );
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    const field = within(card).getByLabelText('Token de API do Cloudflare');
    const token = Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
    await user.click(field);
    await user.paste(token);
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    await waitFor(() => expect(field).toHaveAccessibleDescription(/O Cloudflare não respondeu a tempo/));
    expect(field).toHaveValue('');
    expect(within(card).getByRole('button', { name: 'Trocar token' })).toBeEnabled();
  });

  it('Cloudflare: depois de trocar o token, desativar o monitoramento tira o cartão; reativada, a conta pede o token', async () => {
    const user = userEvent.setup();
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`);
    const sheet = await screen.findByRole('dialog', {
      name: `Conta do Cloudflare ${DEMO_ACCOUNTS.alfaCloudflare}`,
    });
    const card = within(sheet).getByRole('group', { name: 'Token de API guardado' });
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    const token = Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
    await user.click(within(card).getByLabelText('Token de API do Cloudflare'));
    await user.paste(token);
    await user.click(within(card).getByRole('button', { name: 'Trocar token' }));
    await within(card).findByText(/guardado no cofre do nó/);

    // Desativar apaga o token na API (e no mock): a conta relida vale sobre a troca feita aqui.
    await user.click(within(sheet).getByRole('button', { name: 'Desativar monitoramento' }));
    await waitFor(() =>
      expect(within(sheet).queryByRole('group', { name: 'Token de API guardado' })).not.toBeInTheDocument(),
    );
    expect(within(sheet).getByText(/Reative o monitoramento para colar o token/)).toBeInTheDocument();
    expect(within(sheet).queryByLabelText('Token de API do Cloudflare')).not.toBeInTheDocument();

    await user.click(within(sheet).getByRole('button', { name: 'Reativar monitoramento' }));
    expect(await within(sheet).findByLabelText('Token de API do Cloudflare')).toHaveValue('');
    expect(within(sheet).queryByRole('group', { name: 'Token de API guardado' })).not.toBeInTheDocument();
    expect(within(sheet).queryByText(/guardado no cofre do nó/)).not.toBeInTheDocument();
  });

  it('Cloudflare: quem só lê vê o cartão, sem o campo, sem trocar e sem remover', async () => {
    renderAt(`/cadastros/contas?conta=018f2c1e-0000-7000-8000-0000000c0005`, { me: demoMe('leitura') });
    const card = await screen.findByRole('group', { name: 'Token de API guardado' });
    expect(within(card).getByText(`…${DEMO_CLOUDFLARE_TOKEN_SUFFIX}`)).toBeInTheDocument();
    expect(within(card).queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Token de API do Cloudflare')).not.toBeInTheDocument();
  });

  it('Cloudflare: conta nova sem token mostra o campo; o mock recusa como a API', async () => {
    const user = userEvent.setup();
    renderAt('/cadastros/contas');
    await user.click(await screen.findByRole('button', { name: 'Cadastrar conta' }));
    const sheet = await screen.findByRole('dialog', { name: 'Cadastrar conta' });
    await user.selectOptions(within(sheet).getByLabelText('Provedor'), 'cloudflare');
    await user.type(
      within(sheet).getByLabelText('ID da conta do Cloudflare'),
      'd0e0000000000000000000000000b2fb',
    );
    await user.click(within(sheet).getByRole('button', { name: 'Cadastrar conta' }));
    expect(
      await within(sheet).findByText(/Falta colar o token de leitura do Cloudflare/),
    ).toBeInTheDocument();
    const field = within(sheet).getByLabelText('Token de API do Cloudflare');
    const token = Array.from(crypto.getRandomValues(new Uint8Array(24)), (byte) =>
      byte.toString(16).padStart(2, '0'),
    ).join('');
    await user.click(field);
    await user.paste(token);
    await user.click(within(sheet).getByRole('button', { name: 'Guardar token' }));
    expect(field).toHaveValue('');
    // O cartão entra no lugar do campo, com a confirmação e o foco; do token, só o fim do ID.
    const card = await within(sheet).findByRole('group', { name: 'Token de API guardado' });
    expect(within(card).getByRole('status')).toHaveTextContent(/guardado no cofre do nó \(…[0-9a-f]{4}\)/);
    expect(within(card).getByText('Token de API guardado')).toHaveFocus();
    expect(document.body.innerHTML).not.toContain(token);
  });
});

describe('Lista de proteção (T7.4)', { timeout: FORM_TIMEOUT }, () => {
  it('recusa identificador fora do formato do tipo, inclui o válido e remove com confirmação', async () => {
    renderAt('/cadastros/protecao');
    expect(await rowsOf('Lista de proteção do cliente')).toHaveLength(3);
    await userEvent.click(screen.getByRole('button', { name: 'Incluir item' }));
    const sheet = await screen.findByRole('dialog', { name: 'Incluir na lista de proteção' });
    await userEvent.selectOptions(within(sheet).getByLabelText('Tipo'), 'access_key');
    await userEvent.type(within(sheet).getByLabelText('Identificador'), 'abc');
    await userEvent.type(
      within(sheet).getByLabelText('Motivo (obrigatório)'),
      'Chave do sistema de pagamentos.',
    );
    await userEvent.click(within(sheet).getByRole('button', { name: 'Incluir' }));
    expect(within(sheet).getByLabelText('Identificador')).toHaveAccessibleDescription(
      /identificador fora do formato/,
    );
    await userEvent.clear(within(sheet).getByLabelText('Identificador'));
    await userEvent.type(within(sheet).getByLabelText('Identificador'), 'AKIAIOSFODNN7EXAMPLE');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Incluir' }));
    await waitFor(async () => expect(await rowsOf('Lista de proteção do cliente')).toHaveLength(4));

    await userEvent.click(screen.getByRole('button', { name: 'loja-exemplo-backups' }));
    const edit = await screen.findByRole('dialog', { name: 'loja-exemplo-backups' });
    await userEvent.click(within(edit).getByRole('button', { name: 'Remover da lista' }));
    await userEvent.click(within(edit).getByRole('button', { name: 'Confirmar remoção' }));
    await waitFor(async () => expect(await rowsOf('Lista de proteção do cliente')).toHaveLength(3));
  });
});

describe('Exceções (T7.5)', { timeout: FORM_TIMEOUT }, () => {
  it('mostra quantos alertas cada uma marcou e a validade; cria e edita', async () => {
    renderAt('/cadastros/excecoes');
    const rows = await rowsOf('Exceções de alerta do cliente');
    expect(rows).toHaveLength(3);
    expect(rows.find((row) => row.textContent?.includes('relatorios-app'))).toHaveTextContent('48 alertas');
    expect(rows.find((row) => row.textContent?.includes('203.0.113.0/24'))).toHaveTextContent('Vencida em');

    await userEvent.click(screen.getByRole('button', { name: 'Nova exceção' }));
    const sheet = await screen.findByRole('dialog', { name: 'Nova exceção' });
    // O caminho mais fácil vem antes do número da regra.
    expect(sheet).toHaveTextContent(
      'O caminho mais fácil é criar a exceção a partir de um alerta ou de um caso',
    );
    await userEvent.type(within(sheet).getByLabelText(/^Regra/), '80254');
    await userEvent.selectOptions(within(sheet).getByLabelText('Comparar por'), 'ip');
    await userEvent.type(within(sheet).getByLabelText(/^Valor/), 'não-é-ip');
    await userEvent.type(within(sheet).getByLabelText('Motivo (obrigatório)'), 'VPN da empresa.');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Criar exceção' }));
    expect(within(sheet).getByLabelText(/^Valor/)).toHaveAccessibleDescription(/IP ou faixa CIDR inválida/);
    await userEvent.clear(within(sheet).getByLabelText(/^Valor/));
    await userEvent.type(within(sheet).getByLabelText(/^Valor/), '198.51.100.0/24');
    await userEvent.click(within(sheet).getByRole('button', { name: 'Criar exceção' }));
    await waitFor(async () => expect(await rowsOf('Exceções de alerta do cliente')).toHaveLength(4));

    // Exceção vencida: mudar só o motivo salva, sem reenviar a validade no passado.
    // E-09: o botão de cada exceção diz o título da regra e, abaixo, o número.
    await userEvent.click(
      await screen.findByRole('button', { name: (name) => name.endsWith('Regra 80250') }),
    );
    const expired = await screen.findByRole('dialog', {
      name: (name) => name.startsWith('Exceção da regra 80250: '),
    });
    await userEvent.clear(within(expired).getByLabelText('Motivo'));
    await userEvent.type(within(expired).getByLabelText('Motivo'), 'Troca de senha concluída.');
    await userEvent.click(within(expired).getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const expiredRow = (await rowsOf('Exceções de alerta do cliente')).find((row) =>
      row.textContent?.includes('Troca de senha concluída.'),
    ) as HTMLElement;
    expect(expiredRow).toHaveTextContent('Vencida em');

    await userEvent.click(screen.getByRole('button', { name: (name) => name.endsWith('Regra 80202') }));
    const edit = await screen.findByRole('dialog', {
      name: (name) => name.startsWith('Exceção da regra 80202'),
    });
    expect(edit).toHaveTextContent('48 alertas marcados por esta exceção');
    await userEvent.clear(within(edit).getByLabelText('Motivo'));
    await userEvent.type(within(edit).getByLabelText('Motivo'), 'Correção do job em andamento.');
    await userEvent.click(within(edit).getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(await screen.findByText('Correção do job em andamento.')).toBeInTheDocument();
  });

  it('E-09: o título da regra no lugar do número; num nó de antes (404), só o número', async () => {
    renderAt('/cadastros/excecoes', undefined, undefined, [
      http.get(`${API_URL}/v1/alert-exceptions/rule-titles`, ({ request }) => {
        expect(new URL(request.url).searchParams.get('ruleIds')).toBe('80202,80250,80270');
        return HttpResponse.json({ items: [{ ruleId: '80270', title: 'Bucket com leitura pública' }] });
      }),
    ]);
    const button = await screen.findByRole('button', { name: 'Bucket com leitura públicaRegra 80270' });
    expect(button).toBeInTheDocument();
    // A regra sem título continua pelo número.
    expect(screen.getByRole('button', { name: '80202' })).toBeInTheDocument();
  });

  it('E-09: num nó de antes, a rota não existe e a lista mostra só o número', async () => {
    renderAt('/cadastros/excecoes', undefined, undefined, [
      http.get(`${API_URL}/v1/alert-exceptions/rule-titles`, () =>
        HttpResponse.json({ message: 'Não encontrado' }, { status: 404 }),
      ),
    ]);
    expect(await screen.findByRole('button', { name: '80270' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '80250' })).toBeInTheDocument();
  });

  // Duas telas em sequência: no runner da CI, sob carga, a lista ainda carregava ao fim da espera padrão (3 s).
  it('a exceção criada ao marcar um alerta como legítimo aparece aqui', { timeout: 30_000 }, async () => {
    const router = renderAt('/?visao=alertas&severidade=critical');
    await userEvent.click(
      await screen.findByRole('button', {
        name: 'Abrir o alerta: Tentativa de desligar a trilha do CloudTrail',
      }),
    );
    const panel = await screen.findByRole('dialog');
    await userEvent.click(within(panel).getByRole('button', { name: 'É esperado (falso positivo)' }));
    await userEvent.click(within(panel).getByRole('radio', { name: /^Esperado ou autorizado/ }));
    await userEvent.click(within(panel).getByRole('button', { name: 'Confirmar' }));
    const offer = (await within(panel).findByText('Criar exceção para alertas iguais?')).closest(
      'form',
    ) as HTMLFormElement;
    await userEvent.type(within(offer).getByLabelText('Motivo (obrigatório)'), 'Manutenção agendada.');
    await userEvent.click(within(offer).getByRole('button', { name: 'Criar exceção' }));
    await within(panel).findByText(/Exceção criada/);
    await userEvent.keyboard('{Escape}');
    await router.navigate('/cadastros/excecoes');
    expect(
      await screen.findByText('Manutenção agendada.', undefined, { timeout: 12_000 }),
    ).toBeInTheDocument();
  });
});

describe('papel de leitura nos cadastros', { timeout: FORM_TIMEOUT }, () => {
  it('vê as listas, sem os botões de escrita', async () => {
    renderAt('/cadastros/excecoes', { me: demoMe('leitura') });
    expect(await rowsOf('Exceções de alerta do cliente')).toHaveLength(3);
    expect(screen.queryByRole('button', { name: 'Nova exceção' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: '80202' }));
    const sheet = await screen.findByRole('dialog');
    expect(within(sheet).queryByRole('button', { name: /Remover/ })).not.toBeInTheDocument();
  });
});

describe('"Por página" nos cadastros', { timeout: FORM_TIMEOUT }, () => {
  /** Os pedidos de uma lista: "página/tamanho". */
  function watch(path: string): string[] {
    const asked: string[] = [];
    server.events.on('request:start', ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname.endsWith(path)) {
        asked.push(`${url.searchParams.get('page')}/${url.searchParams.get('pageSize')}`);
      }
    });
    return asked;
  }
  afterEach(() => server.events.removeAllListeners());

  it.each([
    {
      screen: 'Clientes',
      path: '/cadastros/clientes',
      api: '/v1/tenants',
      caption: 'Clientes',
    },
    { screen: 'Usuários', path: '/cadastros/usuarios', api: '/v1/users', caption: 'Usuários do cliente' },
    {
      screen: 'Contas cloud',
      path: '/cadastros/contas',
      api: '/v1/cloud-accounts',
      caption: 'Contas cloud do cliente',
    },
    {
      screen: 'Lista de proteção',
      path: '/cadastros/protecao',
      api: '/v1/protected-resources',
      caption: 'Lista de proteção do cliente',
    },
    {
      screen: 'Exceções',
      path: '/cadastros/excecoes',
      api: '/v1/alert-exceptions',
      caption: 'Exceções de alerta do cliente',
    },
  ] as const)(
    '$screen: o tamanho da URL vai à API (até 100, o máximo da rota); a troca fica na URL e volta à primeira página',
    async (item) => {
      const asked = watch(item.api);
      const me =
        item.screen === 'Clientes'
          ? demoMe('admin_verax', { activeTenantId: null, scopeTenantId: null })
          : demoMe('admin_cliente');
      const router = renderAt(`${item.path}?por_pagina=10`, { me });
      await rowsOf(item.caption);
      await waitFor(() => expect(asked).toContain('1/10'));
      const frame = screen.getByRole('region', { name: `Tabela: ${item.caption}` });
      const nav = within(frame.parentElement ?? document.body).getByRole('navigation', { name: 'Paginação' });
      expect(within(nav).getByLabelText('Por página')).toHaveValue('10');
      // O maior tamanho oferecido é o máximo que a rota aceita desde que nasceu (100).
      expect(
        within(within(nav).getByLabelText('Por página'))
          .getAllByRole('option')
          .map((option) => option.textContent),
      ).toEqual(['10', '25', '50', '100']);
      await userEvent.selectOptions(within(nav).getByLabelText('Por página'), '100');
      await waitFor(() =>
        expect(new URLSearchParams(router.state.location.search).get('por_pagina')).toBe('100'),
      );
      expect(new URLSearchParams(router.state.location.search).get('pagina')).toBeNull();
      await waitFor(() => expect(asked).toContain('1/100'));
    },
  );

  it('passar de página mantém o tamanho escolhido', async () => {
    const asked = watch('/v1/protected-resources');
    const router = renderAt('/cadastros/protecao?por_pagina=10', { me: demoMe('admin_cliente') }, undefined, [
      http.get(`${API_URL}/v1/protected-resources`, () =>
        HttpResponse.json({ items: [], page: 1, pageSize: 10, total: 30 }),
      ),
    ]);
    const nav = await screen.findByRole('navigation', { name: 'Paginação' });
    await waitFor(() => expect(nav).toHaveTextContent('1–10 de 30'));
    await userEvent.click(within(nav).getByRole('button', { name: 'Próxima página' }));
    await waitFor(() => expect(asked).toContain('2/10'));
    const search = new URLSearchParams(router.state.location.search);
    expect(search.get('pagina')).toBe('2');
    expect(search.get('por_pagina')).toBe('10');
  });

  it('as exceções amplas têm o próprio "Por página", que vai à API sem mexer na URL da lista de cima', async () => {
    const asked = watch('/v1/scoped-exceptions');
    const router = renderAt('/cadastros/excecoes', { me: demoMe('admin_cliente'), cases: 'on' }, undefined, [
      http.get(`${API_URL}/v1/scoped-exceptions`, ({ request }) => {
        const params = new URL(request.url).searchParams;
        return HttpResponse.json({
          items: [],
          page: Number(params.get('page')),
          pageSize: Number(params.get('pageSize')),
          total: 45,
        });
      }),
    ]);
    const section = await screen.findByRole('region', { name: 'Exceções amplas' });
    await waitFor(() => expect(asked).toContain('1/20'));
    const nav = within(section).getByRole('navigation', { name: 'Paginação' });
    await waitFor(() => expect(nav).toHaveTextContent('Página 1 de 3'));
    await userEvent.click(within(nav).getByRole('button', { name: 'Próxima página' }));
    await waitFor(() => expect(asked).toContain('2/20'));
    await userEvent.selectOptions(within(nav).getByLabelText('Por página'), '50');
    await waitFor(() => expect(asked).toContain('1/50'));
    expect(router.state.location.search).not.toContain('por_pagina');
  });
});
