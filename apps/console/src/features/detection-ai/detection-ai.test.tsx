import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { createFakeState } from '@/mocks/fake-admin-api';
import { renderConsole } from '@/test/render';

const ACTIVE_ID = '01JC0000000000000000000D01';
/** Uma chave de mentira, só no formato (nenhuma chave real). */
const FAKE_KEY = `sk-ant-api99-${'x'.repeat(40)}abcd`;

/**
 * A IA nos casos de uso no console, sobre a API simulada (`mocks/fake-detection-ai.ts`): a chave cadastrada aparece só
 * pelo final, e o cliente começa desligado, com o limite do mês para definir.
 */
describe('IA nos casos de uso', () => {
  it('cadastra a chave e a tela mostra só o final', async () => {
    const user = userEvent.setup();
    renderConsole('/ia', createFakeState());
    const region = await screen.findByRole('region', { name: 'Chave da API' });
    expect(within(region).getByText('nenhuma')).toBeInTheDocument();
    const input = within(region).getByLabelText('Cadastrar a chave');
    await user.type(input, FAKE_KEY);
    await user.click(within(region).getByRole('button', { name: 'Salvar' }));
    await within(region).findByText('…abcd');
    expect(input).toHaveValue('');
    expect(region).not.toHaveTextContent(FAKE_KEY);
  });

  it('recusa o que não parece uma chave', async () => {
    const user = userEvent.setup();
    renderConsole('/ia', createFakeState());
    const region = await screen.findByRole('region', { name: 'Chave da API' });
    await user.type(within(region).getByLabelText('Cadastrar a chave'), 'senha-qualquer');
    await user.click(within(region).getByRole('button', { name: 'Salvar' }));
    expect(await within(region).findByRole('alert')).toBeInTheDocument();
  });

  it('liga para um cliente com o limite do mês', async () => {
    const user = userEvent.setup();
    renderConsole(`/clientes/${ACTIVE_ID}`, createFakeState());
    const panel = await screen.findByRole('region', { name: 'IA nos casos de uso e na triagem' });
    await within(panel).findByText(/Nenhuma chave da API cadastrada/);
    const toggle = within(panel).getByLabelText('Ligada para este cliente');
    expect(toggle).not.toBeChecked();
    await user.click(toggle);
    const limit = within(panel).getByLabelText('Limite do mês (US$)');
    await user.clear(limit);
    await user.type(limit, '0');
    expect(within(panel).getByText(/De US\$ 1 a US\$ 5.000/)).toBeInTheDocument();
    await user.clear(limit);
    await user.type(limit, '35,50');
    await user.click(within(panel).getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(within(panel).getByText(/de US\$ 35,50/)).toBeInTheDocument());
    expect(within(panel).getByLabelText('Ligada para este cliente')).toBeChecked();
  });
});
