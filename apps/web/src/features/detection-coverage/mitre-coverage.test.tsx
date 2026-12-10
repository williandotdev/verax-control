import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type CoverageTactic, type DetectionCoverage, MITRE_TACTICS } from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { MitreCoverage } from './mitre-coverage';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => server.resetHandlers());
afterAll(() => server.close());

const HEADING = 'Cobertura: o que as regras sabem detectar';

const tactic = (name: CoverageTactic['tactic'], over: Partial<CoverageTactic> = {}): CoverageTactic => ({
  tactic: name,
  techniques: [],
  active: 0,
  needsSource: 0,
  customRules: 0,
  ...over,
});

function renderWith(response: () => Response) {
  server.use(http.get(`${API_URL}/v1/detection-coverage`, response));
  render(
    <QueryClientProvider client={createQueryClient()}>
      <MitreCoverage />
    </QueryClientProvider>,
  );
}

describe('cobertura por tática na aba MITRE', () => {
  it('conta só o que roda: a tática só com casos que precisam de fonte não é coberta', async () => {
    const body: DetectionCoverage = {
      catalog: { available: true },
      scenarios: [],
      customRules: null,
      suggestions: null,
      mitre: MITRE_TACTICS.map(({ name }) =>
        name === 'Credential Access'
          ? tactic(name, { active: 1, techniques: ['T1110'] })
          : name === 'Exfiltration'
            ? tactic(name, { needsSource: 2 })
            : tactic(name),
      ),
    };
    renderWith(() => HttpResponse.json(body));
    // Fechada na abertura: o rótulo do trecho já dá o resumo.
    const toggle = await screen.findByText('Ver a cobertura (1 de 14 táticas cobertas)');
    const details = toggle.closest('details');
    expect(details).not.toHaveAttribute('open');
    await userEvent.click(toggle);
    expect(details).toHaveAttribute('open');
    const table = screen.getByRole('table', {
      name: 'Cobertura de detecção por tática do MITRE ATT&CK',
    });
    expect(within(table).getByRole('row', { name: /Acesso a credenciais/ })).toHaveTextContent('T1110');
    expect(within(table).getByRole('row', { name: /Exfiltração/ })).toHaveTextContent('nenhuma: falta fonte');
    expect(screen.getByText(/1 tática coberta de 14/)).toBeInTheDocument();
  });

  it('o nó numa versão sem a cobertura (404): a seção some, sem caixa de erro', async () => {
    renderWith(() => HttpResponse.json({ statusCode: 404, message: 'Não encontrado' }, { status: 404 }));
    expect(await screen.findByRole('heading', { name: HEADING })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('heading', { name: HEADING })).not.toBeInTheDocument());
    expect(screen.queryByText('Não encontrado.')).not.toBeInTheDocument();
  });

  it('outro erro aparece, com o "Tentar de novo"', async () => {
    renderWith(() => HttpResponse.json({ statusCode: 500, message: 'Erro' }, { status: 500 }));
    expect(
      await screen.findByRole('button', { name: /Tentar de novo/ }, { timeout: 8_000 }),
    ).toBeInTheDocument();
  });
});
