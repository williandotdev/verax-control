import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { createFakeState } from '@/mocks/fake-admin-api';
import { renderConsole } from '@/test/render';

const PAID_ID = '01JC0000000000000000000B01';
const ACTIVE_ID = '01JC0000000000000000000D01';
/** Os subdomínios públicos FICTÍCIOS: o do Cliente Demo B (na API simulada) e um novo para o contrato ativo. */
const PAID_HASH = 'q4w8e2rt';
const NEW_HASH = 'k7q2m9xa';

/**
 * O endereço público de cada cliente sobre a API simulada (`mocks/fake-tenants.ts`), com clientes FICTÍCIOS: o
 * subdomínio e os endereços na lista (com a busca e o botão de copiar), no detalhe, e o registro de um subdomínio novo
 * com a confirmação pelo slug, o aviso e a recusa de um nome que é de outro cliente.
 */
describe('clientes: endereço público', () => {
  it('a lista mostra o subdomínio público, o painel e a API de cada cliente, e copia com um clique', async () => {
    const { user } = renderConsole('/clientes');
    const table = await screen.findByRole('table', { name: /Clientes/ });
    const paid = within(table).getByRole('row', { name: /Cliente Demo B/ });
    expect(paid).toHaveTextContent(PAID_HASH);
    expect(paid).toHaveTextContent(`https://${PAID_HASH}.control.veraxsistemas.com.br`);
    expect(paid).toHaveTextContent(`https://api-${PAID_HASH}.veraxsistemas.com.br`);
    // O slug (o id interno) continua na linha, à parte do endereço.
    expect(paid).toHaveTextContent('cliente-demo-b');
    // Sem subdomínio próprio, o endereço é o slug.
    const active = within(table).getByRole('row', { name: /Cliente Demo Z/ });
    expect(active).toHaveTextContent('https://contrato-ativo.control.veraxsistemas.com.br');

    await user.click(
      within(paid).getByRole('button', { name: 'Copiar o endereço do painel de Cliente Demo B S.A.' }),
    );
    expect(await within(paid).findByText('Copiado.')).toBeInTheDocument();
    await expect(navigator.clipboard.readText()).resolves.toBe(
      `https://${PAID_HASH}.control.veraxsistemas.com.br`,
    );
  });

  it('a busca acha o cliente pelo subdomínio público, pelo slug ou pelo nome', async () => {
    const { user } = renderConsole('/clientes');
    const search = await screen.findByLabelText('Buscar cliente');
    await user.type(search, PAID_HASH.slice(0, 5));
    const table = screen.getByRole('table', { name: /Clientes/ });
    expect(within(table).getAllByRole('row')).toHaveLength(2);
    expect(within(table).getByRole('row', { name: /Cliente Demo B/ })).toBeInTheDocument();
    await user.clear(search);
    await user.type(search, 'contrato-ativo');
    expect(
      within(screen.getByRole('table', { name: /Clientes/ })).getByRole('row', { name: /Cliente Demo Z/ }),
    ).toBeInTheDocument();
    await user.clear(search);
    await user.type(search, 'nenhum-assim');
    expect(screen.getByText('Nenhum cliente com esse nome, slug ou subdomínio.')).toBeInTheDocument();
  });

  it('o detalhe separa o slug do subdomínio público e lista os endereços anteriores', async () => {
    renderConsole(`/clientes/${PAID_ID}`);
    const address = await screen.findByRole('region', { name: 'Endereço público' });
    expect(address).toHaveTextContent(PAID_HASH);
    expect(address).toHaveTextContent(`https://api-${PAID_HASH}.veraxsistemas.com.br`);
    expect(address).toHaveTextContent('O slug (o id interno, cliente-demo-b)');
    const previous = within(address).getByRole('list', { name: 'Subdomínios públicos anteriores' });
    expect(previous).toHaveTextContent('cliente-demo-b');
    expect(previous).toHaveTextContent('dono@example.com');
  });

  it('registra o subdomínio público novo com o aviso e a confirmação pelo slug', async () => {
    const state = createFakeState();
    const { user } = renderConsole(`/clientes/${ACTIVE_ID}`, state);
    const address = await screen.findByRole('region', { name: 'Endereço público' });
    await user.click(within(address).getByRole('button', { name: 'Registrar subdomínio público…' }));
    // O aviso: só registra, e a infraestrutura já tem de atender o endereço novo.
    expect(within(address).getByRole('note')).toHaveTextContent(
      'Só registra no plano de controle: nada muda no DNS, no túnel nem no nó.',
    );
    expect(within(address).getByRole('note')).toHaveTextContent('O endereço antigo deixa de funcionar');

    // Fora do formato, nem chega à confirmação.
    const field = within(address).getByLabelText('Novo subdomínio público');
    await user.type(field, 'X-');
    await user.click(within(address).getByRole('button', { name: 'Continuar' }));
    expect(field).toHaveAttribute('aria-invalid', 'true');
    expect(within(address).queryByLabelText(/Digite o slug/)).not.toBeInTheDocument();

    await user.clear(field);
    await user.type(field, NEW_HASH);
    await user.click(within(address).getByRole('button', { name: 'Continuar' }));
    expect(address).toHaveTextContent(`passa de contrato-ativo para ${NEW_HASH}`);
    const confirm = within(address).getByRole('button', { name: 'Registrar subdomínio' });
    expect(confirm).toBeDisabled();
    // A confirmação é o slug (o id interno), não o endereço.
    await user.type(within(address).getByLabelText(/Digite o slug/), 'contrato-ativo');
    await user.click(confirm);

    expect(
      await within(address).findByText(`Subdomínio público registrado: ${NEW_HASH} (antes: contrato-ativo).`),
    ).toBeInTheDocument();
    expect(state.tenants.tenants.get(ACTIVE_ID)?.publicSubdomain).toBe(NEW_HASH);
    expect(
      await within(address).findByText(`https://${NEW_HASH}.control.veraxsistemas.com.br`),
    ).toBeInTheDocument();
    expect(within(address).getByRole('list', { name: 'Subdomínios públicos anteriores' })).toHaveTextContent(
      'contrato-ativo',
    );
  });

  it('o "Gerar" do registro preenche um subdomínio livre (pula o que já é de outro cliente)', async () => {
    const state = createFakeState();
    state.tenants.suggestions = [PAID_HASH, NEW_HASH];
    const { user } = renderConsole(`/clientes/${ACTIVE_ID}`, state);
    const address = await screen.findByRole('region', { name: 'Endereço público' });
    await user.click(within(address).getByRole('button', { name: 'Registrar subdomínio público…' }));
    await user.click(within(address).getByRole('button', { name: 'Gerar' }));
    await waitFor(() =>
      expect(within(address).getByLabelText('Novo subdomínio público')).toHaveValue(NEW_HASH),
    );
    // Gerar não registra: o endereço continua o de antes até a confirmação.
    expect(state.tenants.tenants.get(ACTIVE_ID)?.publicSubdomain).toBe('contrato-ativo');
  });

  it('um subdomínio que é de outro cliente volta com o erro no campo, e nada muda', async () => {
    const state = createFakeState();
    const { user } = renderConsole(`/clientes/${ACTIVE_ID}`, state);
    const address = await screen.findByRole('region', { name: 'Endereço público' });
    await user.click(within(address).getByRole('button', { name: 'Registrar subdomínio público…' }));
    await user.type(within(address).getByLabelText('Novo subdomínio público'), PAID_HASH);
    await user.click(within(address).getByRole('button', { name: 'Continuar' }));
    await user.type(within(address).getByLabelText(/Digite o slug/), 'contrato-ativo');
    await user.click(within(address).getByRole('button', { name: 'Registrar subdomínio' }));

    expect(
      await within(address).findByText('Este subdomínio não está disponível. Escolha outro.'),
    ).toBeInTheDocument();
    expect(within(address).getByLabelText('Novo subdomínio público')).toHaveAttribute('aria-invalid', 'true');
    expect(state.tenants.tenants.get(ACTIVE_ID)?.publicSubdomain).toBe('contrato-ativo');
  });
});
