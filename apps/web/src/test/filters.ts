import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect } from 'vitest';

/** Abre "Mais filtros" (a janela com os campos fora da linha dos filtros) e devolve a janela. */
export async function openMoreFilters(): Promise<HTMLElement> {
  await userEvent.click(screen.getByRole('button', { name: /^Mais filtros/ }));
  return screen.findByRole('dialog', { name: 'Mais filtros' });
}

/** Escolhe em "Mais filtros" (rótulo do campo → valor da opção) e aplica: a janela fecha. */
export async function filterBy(choices: Readonly<Record<string, string>>): Promise<void> {
  const dialog = await openMoreFilters();
  for (const [label, value] of Object.entries(choices)) {
    await userEvent.selectOptions(within(dialog).getByLabelText(label), value);
  }
  await userEvent.click(within(dialog).getByRole('button', { name: 'Aplicar' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Mais filtros' })).toBeNull());
}
