import { permissionsOf, ROLES } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { NAVIGATION, visibleNavigation } from './navigation';

const groupsOf = (role: (typeof ROLES)[number]) =>
  visibleNavigation(permissionsOf(role), role).map((group) => [
    group.label,
    group.items.map((item) => item.label),
  ]);

describe('menu (R-09)', () => {
  it('três grupos curtos no lugar de "Administração", com os mesmos endereços', () => {
    expect(NAVIGATION.map((group) => group.label)).toEqual(['Operação', 'Fontes e regras', 'Conta', 'Verax']);
    // "Operação" tem uma entrada a mais desde a revisão de acessos (08/12/2026, pedido do responsável: a tela no menu).
    for (const group of visibleNavigation(permissionsOf('admin_verax'), 'admin_verax')) {
      expect(group.items.length).toBeLessThanOrEqual(group.label === 'Operação' ? 5 : 4);
    }
    const addresses = NAVIGATION.flatMap((group) => group.items.map((item) => item.to)).sort();
    expect(addresses).toEqual(
      [
        '/',
        '/acessos',
        '/alertas-sem-dono',
        '/ativos',
        '/auditoria',
        '/bloqueios',
        '/cadastros/agentes',
        '/cadastros/clientes',
        '/cadastros/contas',
        '/cadastros/escalonamento',
        '/cadastros/excecoes',
        '/cadastros/plano',
        '/cadastros/protecao',
        '/cadastros/regras',
        '/cadastros/usuarios',
        '/postura',
      ].sort(),
    );
  });

  it('quem só lê não vê "Administração"; os clientes ficam no grupo da Verax', () => {
    for (const role of ROLES) {
      expect(groupsOf(role).map(([label]) => label)).not.toContain('Administração');
    }
    expect(groupsOf('admin_verax').at(-1)).toEqual(['Verax', ['Clientes', 'Alertas sem dono']]);
    expect(groupsOf('leitura').map(([label]) => label)).not.toContain('Verax');
  });

  it('os casos de uso (as regras de detecção do cliente) só aparecem para quem administra', () => {
    for (const role of ROLES) {
      const labels = groupsOf(role).flatMap(([, items]) => items);
      expect(labels.includes('Casos de uso'), role).toBe(role === 'admin_verax' || role === 'admin_cliente');
    }
    // Sem o papel, a entrada não aparece (a tela não tem permissão própria).
    const withoutRole = visibleNavigation(permissionsOf('admin_cliente')).flatMap((group) => group.items);
    expect(withoutRole.map((item) => item.label)).not.toContain('Casos de uso');
  });

  it('a revisão de acessos só aparece para quem administra (a equipe da Verax acompanha)', () => {
    for (const role of ROLES) {
      const labels = groupsOf(role).flatMap(([, items]) => items);
      expect(labels.includes('Acessos'), role).toBe(role === 'admin_verax' || role === 'admin_cliente');
    }
  });
});
