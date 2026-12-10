import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { createFakeState } from '@/mocks/fake-admin-api';
import { renderConsole } from '@/test/render';

/** Os subdomínios FICTÍCIOS: o do Cliente Demo B (já tomado na API simulada) e os que o "Gerar" devolve. */
const TAKEN_HASH = 'q4w8e2rt';
const FIRST_HASH = 'm3n8b2vx';
const SECOND_HASH = 'h6j1c9pz';

type User = ReturnType<typeof renderConsole>['user'];

async function fillForm(user: User, slug: string): Promise<void> {
  await waitFor(() => expect(screen.getByLabelText('Volume de logs (GB/dia)')).toHaveValue('3'));
  await user.type(screen.getByLabelText('Razão social'), 'Cliente Demo G Ltda');
  await user.type(screen.getByLabelText('CNPJ'), '11.222.333/0001-81');
  await user.type(
    screen.getByLabelText('E-mail do administrador do cliente'),
    'admin@cliente-demo-g.example',
  );
  await user.type(screen.getByLabelText('Slug (id interno)'), slug);
  await user.click(screen.getByRole('radio', { name: 'Infraestrutura da Verax' }));
  await user.click(screen.getByRole('button', { name: 'Calcular a cotação' }));
  await screen.findByRole('region', { name: 'Cotação de referência' });
}

async function confirmCreate(user: User, slug: string): Promise<void> {
  await user.click(screen.getByRole('button', { name: 'Revisar e confirmar…' }));
  const confirm = screen.getByRole('region', { name: 'Confirmar o cadastro' });
  await user.type(within(confirm).getByLabelText(/Digite o slug/), slug);
  await user.click(within(confirm).getByRole('button', { name: 'Criar e provisionar' }));
}

/** O subdomínio público no cadastro de um cliente novo, sobre a API simulada (`mocks/fake-tenants.ts`). */
describe('cadastro: o subdomínio público com o "Gerar"', () => {
  it('o "Gerar" preenche um subdomínio sorteado, e cada clique traz outro', async () => {
    const state = createFakeState();
    state.tenants.suggestions = [FIRST_HASH, SECOND_HASH];
    const { user } = renderConsole('/clientes/novo', state);
    const field = await screen.findByLabelText('Subdomínio público');
    expect(field).toHaveValue('');
    await user.click(screen.getByRole('button', { name: 'Gerar' }));
    await waitFor(() => expect(field).toHaveValue(FIRST_HASH));
    await user.click(screen.getByRole('button', { name: 'Gerar' }));
    await waitFor(() => expect(field).toHaveValue(SECOND_HASH));
  });

  it('o nome tomado por outro cliente volta no campo; o "Gerar" troca e o cliente nasce com o subdomínio novo', async () => {
    const state = createFakeState();
    state.tenants.suggestions = [FIRST_HASH];
    const { user, router } = renderConsole('/clientes/novo', state);
    await fillForm(user, 'cliente-demo-g');
    await user.type(screen.getByLabelText('Subdomínio público'), TAKEN_HASH);
    await confirmCreate(user, 'cliente-demo-g');

    const field = screen.getByLabelText('Subdomínio público');
    expect(await screen.findByRole('alert')).toHaveTextContent('A API recusou o cadastro.');
    expect(field).toHaveAttribute('aria-invalid', 'true');
    expect(field).toHaveAccessibleDescription(/Este subdomínio não está disponível\. Gere outro\./);

    await user.click(screen.getByRole('button', { name: 'Gerar' }));
    await waitFor(() => expect(field).toHaveValue(FIRST_HASH));
    expect(field).not.toHaveAttribute('aria-invalid');
    await user.click(screen.getByRole('button', { name: 'Revisar e confirmar…' }));
    const confirm = screen.getByRole('region', { name: 'Confirmar o cadastro' });
    expect(confirm).toHaveTextContent(FIRST_HASH);
    await user.type(within(confirm).getByLabelText(/Digite o slug/), 'cliente-demo-g');
    await user.click(within(confirm).getByRole('button', { name: 'Criar e provisionar' }));

    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/clientes\/[0-9A-Z]{26}$/));
    const created = [...state.tenants.tenants.values()].find((tenant) => tenant.slug === 'cliente-demo-g');
    expect(created?.publicSubdomain).toBe(FIRST_HASH);
    const address = await screen.findByRole('region', { name: 'Endereço público' });
    expect(address).toHaveTextContent(`https://${FIRST_HASH}.control.veraxsistemas.com.br`);
  });

  it('sem subdomínio público, o endereço é o slug', async () => {
    const state = createFakeState();
    const { user } = renderConsole('/clientes/novo', state);
    await fillForm(user, 'cliente-demo-h');
    await confirmCreate(user, 'cliente-demo-h');
    await screen.findByRole('region', { name: 'Endereço público' });
    const created = [...state.tenants.tenants.values()].find((tenant) => tenant.slug === 'cliente-demo-h');
    expect(created?.publicSubdomain).toBe('cliente-demo-h');
  });
});
