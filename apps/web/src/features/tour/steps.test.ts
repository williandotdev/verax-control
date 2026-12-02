import { type Permission, permissionsOf, type Role, ROLES } from '@verax/shared';
import { describe, expect, it } from 'vitest';
import { NAVIGATION } from '@/layout/navigation';
import { TOUR_STEPS, tourStepsFor, VERAX_SITE } from './steps';

/** A entrada do menu da rota (a permissão e os papéis que ela exige); o detalhe do incidente segue a lista. */
function routeItem(path: string): { permission: Permission; roles?: readonly Role[] } | undefined {
  const { pathname } = new URL(path, 'http://painel.local');
  if (/^\/incidentes\/[^/]+$/.test(pathname)) return { permission: 'incidents:read' };
  return NAVIGATION.flatMap((group) => group.items).find((item) => item.to === pathname);
}
const access = (role: Role) => ({ permissions: permissionsOf(role), role });

describe('percurso do tour', () => {
  it('passos com id único, título e texto curto', () => {
    const ids = TOUR_STEPS.map((step) => step.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const step of TOUR_STEPS) {
      expect(step.title.length, step.id).toBeGreaterThan(0);
      expect(step.body.length, step.id).toBeLessThanOrEqual(300);
    }
  });

  // A tela Detecções (16/11/2026) tem 9 passos, com os casos; com Fontes, Ataques web, Exceções, Regras e Plano
  // (02/12/2026) e Escalonamento, o admin da Verax vê 26.
  it.each(ROLES)('%s: de 12 a 26 passos, só por telas que o papel abre', (role) => {
    const { permissions } = access(role);
    const steps = tourStepsFor(access(role));
    expect(steps.length).toBeGreaterThanOrEqual(12);
    expect(steps.length).toBeLessThanOrEqual(26);
    for (const step of steps.filter((candidate) => candidate.path)) {
      const item = routeItem(step.path ?? '');
      expect(item, step.id).toBeDefined();
      expect(permissions, step.id).toContain(item?.permission);
      if (item?.roles) expect(item.roles, step.id).toContain(role);
    }
  });

  it('o passo de uma tela só de alguns papéis tem os mesmos papéis do menu', () => {
    for (const step of TOUR_STEPS.filter((candidate) => candidate.path)) {
      expect(step.roles, step.id).toEqual(routeItem(step.path ?? '')?.roles);
    }
  });

  it('começa na tela Detecções e termina no convite para o site, sem destaque', () => {
    expect(TOUR_STEPS[0]?.path).toBe('/');
    const last = TOUR_STEPS.at(-1);
    expect(last?.target).toBeUndefined();
    expect(last?.title).toBe('Gostou? Contrate pelo site');
    expect(last?.link?.href).toBe(VERAX_SITE);
    expect(VERAX_SITE).toBe('https://veraxsistemas.com.br');
  });

  it('os passos exclusivos da Verax e dos administradores saem do tour de quem não os vê', () => {
    const analyst = tourStepsFor(access('analista_cliente')).map((step) => step.id);
    expect(analyst).not.toContain('seletor-cliente');
    expect(analyst).not.toContain('alertas-sem-dono');
    expect(analyst).not.toContain('auditoria');
    expect(analyst).not.toContain('usuarios');
    expect(analyst).not.toContain('regras');
    expect(tourStepsFor(access('admin_cliente')).map((step) => step.id)).toContain('regras');
    expect(tourStepsFor(access('admin_verax'))).toHaveLength(TOUR_STEPS.length);
  });

  it('os exemplos (incidente, alerta e conta AWS) vêm do cliente da sessão, com a lista como reserva', () => {
    const examples = TOUR_STEPS.filter((step) => step.example);
    expect(examples.map((step) => [step.id, step.example, step.path])).toEqual([
      ['incidente', 'incident', '/'],
      ['alerta-validacao', 'finding', '/'],
      ['ataques-web', 'aws-account', '/cadastros/contas'],
    ]);
  });

  it('o painel de hoje: "Fontes" no lugar de "Contas cloud" e a vulnerabilidade como risco', () => {
    const ids = TOUR_STEPS.map((step) => step.id);
    expect(ids).not.toContain('contas-cloud');
    expect(ids).toEqual(expect.arrayContaining(['fontes', 'ataques-web', 'excecoes', 'regras', 'plano']));
    const vulnerabilities = TOUR_STEPS.find((step) => step.id === 'vulnerabilidades');
    expect(vulnerabilities?.body).toMatch(/fora dos alertas/);
  });
});
