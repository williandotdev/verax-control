import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { AwsAccountRegions, AwsSource, CloudAccount } from '@verax/shared';
import { setupServer } from 'msw/node';
import { useState } from 'react';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import type { AwsAccountTab } from '@/features/admin/aws-account-view';
import { AwsOnboardingSection } from '@/features/admin/aws-onboarding-section';
import { api } from '@/lib/api';
import { createQueryClient } from '@/lib/query-client';
import { demoMe } from '@/mocks/fixtures';
import { createHandlers } from '@/mocks/handlers';
import {
  authorizedSourceFixture,
  awsAccountFixture,
  onboardingFixture,
  sourceFixture,
} from '@/test/aws-onboarding-fixtures';
import { type OnboardingApi, onboardingApi, refusal } from '@/test/aws-onboarding-harness';
import { AWS_ONBOARDING_ERROR_TEXTS } from './aws-onboarding-labels';

/** A aba "Regiões" da conta AWS conectada: a lista, tirar uma região da leitura, devolvê-la e o reflexo nas fontes. */

const server = setupServer();
beforeAll(() => server.listen());
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
});
afterAll(() => server.close());

const EXCLUDED_AT = '2026-12-08T12:00:00.000Z';

/** A trilha de todas as regiões, guardada em sa-east-1, e um detector em cada região lida. */
function sourcesFixture() {
  const trail = authorizedSourceFixture('cloudtrail', 'collecting', {
    name: 'principal',
    details: { multiRegion: true },
  });
  const detector = authorizedSourceFixture('guardduty', 'collecting', { name: 'detector-sp' });
  const ireland = authorizedSourceFixture('guardduty', 'collecting', {
    region: 'eu-west-1',
    name: 'detector-irlanda',
  });
  const hub = sourceFixture('security_hub', { region: 'us-east-1', name: 'hub-virginia' });
  return { trail, detector, ireland, hub, all: [trail, detector, ireland, hub] };
}

/** O detalhe da conta com abas, como a página de contas o monta (a aba fica num estado, e não no endereço). */
function Tabbed({ account, canWrite }: { account: CloudAccount; canWrite: boolean }) {
  const [tab, setTab] = useState<AwsAccountTab>('visao-geral');
  return (
    <AwsOnboardingSection
      account={account}
      canWrite={canWrite}
      layout={{ facts: null, advanced: null, tab, onTabChange: setTab }}
    />
  );
}

/** A conta conectada, no detalhe com abas. */
function open(
  sources: AwsSource[],
  { canWrite = true, regions }: { canWrite?: boolean; regions?: AwsAccountRegions | Response } = {},
): { account: CloudAccount; fake: OnboardingApi } {
  const account = awsAccountFixture({ connection: 'connected', ingestFrom: '2026-11-01' });
  const fake = onboardingApi(account, onboardingFixture(account.id, 'collecting', { sources }));
  if (regions !== undefined) fake.setRegions(regions);
  server.use(...fake.handlers, ...createHandlers({ me: demoMe(canWrite ? 'admin_cliente' : 'leitura') }));
  render(
    <QueryClientProvider client={createQueryClient()}>
      <Tabbed account={account} canWrite={canWrite} />
    </QueryClientProvider>,
  );
  return { account, fake };
}

async function showTab(name: string) {
  await userEvent.click(await screen.findByRole('tab', { name: (tab) => tab.startsWith(name) }));
}

const regionsTable = () => screen.findByRole('table', { name: 'Regiões da conta e a leitura de cada uma' });
const rowOf = async (region: string) => {
  const row = within(await regionsTable())
    .getAllByRole('row')
    .find((item) => within(item).queryByRole('rowheader')?.textContent?.startsWith(region));
  if (row === undefined) throw new Error(`sem a linha de ${region}`);
  return within(row);
};

/** A lista de regiões como a API a devolve, com as fora da leitura dadas. */
function regionsView(account: CloudAccount, excluded: readonly string[]): AwsAccountRegions {
  const row = (region: string, sources: number, readSources: number) => ({
    region,
    read: !excluded.includes(region),
    excludedAt: excluded.includes(region) ? EXCLUDED_AT : null,
    sources,
    readSources: excluded.includes(region) ? 0 : readSources,
  });
  return {
    cloudAccountId: account.id,
    regions: [row('sa-east-1', 2, 2), row('eu-west-1', 1, 1), row('us-east-1', 1, 0)],
  };
}

/** A fonte como a API a devolve depois de a região sair da leitura. */
const leftWithRegion = (source: AwsSource): AwsSource => ({
  ...source,
  state: 'revoked',
  stateCode: 'region_excluded',
  stateSince: EXCLUDED_AT,
  authorization: { ...source.authorization, revokedAt: EXCLUDED_AT },
});

describe('aba Regiões da conta AWS', () => {
  it('lista as regiões com a situação e as fontes; tirar uma pede confirmação e diz o que deixa de ser lido', async () => {
    const { trail, detector, ireland, hub, all } = sourcesFixture();
    const { account, fake } = open(all);
    expect(await screen.findByRole('tab', { name: 'Regiões (3)' })).toBeInTheDocument();
    await showTab('Regiões');

    const sp = await rowOf('sa-east-1');
    expect(sp.getByRole('rowheader')).toHaveTextContent('América do Sul (São Paulo)');
    expect(sp.getByText('lida')).toBeInTheDocument();
    expect(sp.getByText('2 fontes · 2 lidas')).toBeInTheDocument();
    expect((await rowOf('us-east-1')).getByText('1 fonte · 0 lidas')).toBeInTheDocument();

    await userEvent.click(sp.getByRole('button', { name: 'Tirar da leitura: sa-east-1' }));
    const confirmation = sp.getByRole('group', { name: 'Confirmação' });
    expect(confirmation).toHaveTextContent('Saem da leitura 2 fontes desta região');
    expect(confirmation).toHaveTextContent('principal');
    expect(confirmation).toHaveTextContent('detector-sp');
    // A trilha de todas as regiões guardada aqui leva junto os eventos das outras regiões: a confirmação avisa.
    expect(confirmation).toHaveTextContent(
      'os eventos das outras regiões que chegam por ela também deixam de ser lidos',
    );
    expect(fake.calls).toEqual([]);

    fake.onRegion('region_exclude', () => {
      fake.set(
        onboardingFixture(account.id, 'collecting', {
          sources: [leftWithRegion(trail), leftWithRegion(detector), ireland, hub],
        }),
      );
      return regionsView(account, ['sa-east-1']);
    });
    await userEvent.click(within(confirmation).getByRole('button', { name: 'Confirmar: tirar sa-east-1' }));

    await waitFor(async () =>
      expect((await rowOf('sa-east-1')).getByText('fora da leitura')).toBeInTheDocument(),
    );
    expect(fake.calls).toEqual([{ route: 'region_exclude', sourceId: 'sa-east-1', body: undefined }]);
    expect(
      (await rowOf('sa-east-1')).getByRole('button', { name: 'Devolver à leitura: sa-east-1' }),
    ).toBeInTheDocument();
    // As fontes da região saem de "Fontes lidas" e aparecem em "Fora da leitura", com o motivo e sem o "Ler".
    expect(await screen.findByRole('tab', { name: 'Fontes lidas (1)' })).toBeInTheDocument();
    await showTab('Fora da leitura');
    const sources = await screen.findByRole('region', { name: 'Fontes de log' });
    expect(
      within(sources).getAllByText(/Região fora da leitura: a região sa-east-1 foi tirada/),
    ).toHaveLength(2);
    expect(within(sources).getAllByText(/Saiu da leitura junto com a região/)).toHaveLength(2);
    expect(
      within(sources).queryByRole('button', { name: /Voltar a ler: .*(principal|detector-sp)/ }),
    ).toBeNull();
    expect(within(sources).queryByRole('checkbox', { name: /principal|detector-sp/ })).toBeNull();
    for (const link of within(sources).getAllByRole('link', { name: 'Regiões' })) {
      expect(link).toHaveAttribute('href', '#aws-regioes');
    }
  });

  it('a fonte nunca lida de uma região fora da leitura diz o motivo e não tem "Ler"', async () => {
    const { all } = sourcesFixture();
    const account = awsAccountFixture();
    open(all, { regions: regionsView(account, ['us-east-1']) });
    expect(await screen.findByRole('tab', { name: 'Regiões (3)' })).toBeInTheDocument();
    await showTab('Fora da leitura');
    const sources = await screen.findByRole('region', { name: 'Fontes de log' });
    expect(
      await within(sources).findByText(/Região fora da leitura: a região us-east-1 foi tirada/),
    ).toBeInTheDocument();
    expect(within(sources).queryByRole('button', { name: /^Ler: .*hub-virginia/ })).toBeNull();
    expect(within(sources).queryByRole('checkbox', { name: /hub-virginia/ })).toBeNull();
  });

  it('devolver uma região: o pedido sai na hora, e a lista passa a dizer o que a API gravou', async () => {
    const { all } = sourcesFixture();
    const account = awsAccountFixture();
    const { fake } = open(all, { regions: regionsView(account, ['eu-west-1']) });
    await showTab('Regiões');
    const ireland = await rowOf('eu-west-1');
    expect(ireland.getByText('fora da leitura')).toBeInTheDocument();
    expect(ireland.getByText(/^desde /)).toBeInTheDocument();
    fake.onRegion('region_include', () => regionsView(account, []));
    await userEvent.click(ireland.getByRole('button', { name: 'Devolver à leitura: eu-west-1' }));
    await waitFor(async () => expect((await rowOf('eu-west-1')).getByText('lida')).toBeInTheDocument());
    expect(fake.calls).toEqual([{ route: 'region_include', sourceId: 'eu-west-1', body: undefined }]);
  });

  it('a recusa da API aparece com o texto do código, e nada muda na lista', async () => {
    const { all } = sourcesFixture();
    const { fake } = open(all);
    await showTab('Regiões');
    fake.onRegion('region_exclude', () => refusal(409, 'REGION_ALREADY_EXCLUDED'));
    const sp = await rowOf('sa-east-1');
    await userEvent.click(sp.getByRole('button', { name: 'Tirar da leitura: sa-east-1' }));
    await userEvent.click(sp.getByRole('button', { name: 'Confirmar: tirar sa-east-1' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      AWS_ONBOARDING_ERROR_TEXTS.REGION_ALREADY_EXCLUDED,
    );
    expect((await rowOf('sa-east-1')).getByText('lida')).toBeInTheDocument();
  });

  it('quem só lê vê a lista, sem botões', async () => {
    const { all } = sourcesFixture();
    const account = awsAccountFixture();
    open(all, { canWrite: false, regions: regionsView(account, ['eu-west-1']) });
    await showTab('Regiões');
    const table = await regionsTable();
    expect(within(table).queryByRole('columnheader', { name: 'Ações' })).toBeNull();
    expect(within(table).queryByRole('button')).toBeNull();
    expect(screen.getByText('Quem administra as contas tira e devolve regiões.')).toBeInTheDocument();
  });

  it('no nó de antes da aba (404), a aba não aparece e nada vira erro', async () => {
    const { all } = sourcesFixture();
    open(all, { regions: refusal(404) });
    expect(await screen.findByRole('tab', { name: /^Fontes lidas/ })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('tab', { name: /^Regiões/ })).toBeNull());
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
