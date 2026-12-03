import { cloudAccountSchema, findingSchema, incidentSchema, paginatedSchema } from '@verax/shared';
import { api } from '@/lib/api';
import type { TourStep } from './steps';

const incidentPage = paginatedSchema(incidentSchema);
const findingPage = paginatedSchema(findingSchema);
const accountPage = paginatedSchema(cloudAccountSchema);

/**
 * Tela de um passo com exemplo, no cliente da sessão: o primeiro incidente (o de maior nota) ou o primeiro alerta
 * ainda em "novo" fora de incidente (o que espera validação), ou, sem nenhum, o primeiro da lista. O admin da Verax pode ter trocado de cliente, então o exemplo não é fixo. Sem nenhum, ou se a busca
 * falhar, o passo fica na própria lista.
 */
export async function examplePath(step: TourStep): Promise<string | undefined> {
  try {
    if (step.example === 'incident') {
      const [first] = (await api.get('/v1/incidents?page=1&pageSize=1', incidentPage)).items;
      if (first) return `/?incidente=${encodeURIComponent(first.id)}`;
    } else if (step.example === 'finding') {
      // Um alerta novo fora de incidente mostra todas as decisões (com "É uma ameaça real"); sem ele, qualquer novo.
      const pending = (await api.get('/v1/findings?status=new&page=1&pageSize=50', findingPage)).items;
      const first =
        pending.find((finding) => finding.incidentId === null) ??
        pending[0] ??
        (await api.get('/v1/findings?page=1&pageSize=1', findingPage)).items[0];
      if (first) return `/?alerta=${encodeURIComponent(first.id)}`;
    } else if (step.example === 'aws-account') {
      const accounts = (await api.get('/v1/cloud-accounts?status=active&page=1&pageSize=50', accountPage))
        .items;
      const aws = accounts.find((account) => account.provider === 'aws');
      if (aws) return `/cadastros/contas?conta=${encodeURIComponent(aws.id)}&aba=ataques-web`;
    }
  } catch {
    // Sem o exemplo, o passo mostra a lista.
  }
  return step.path;
}
