import { Link, useSearchParams } from 'react-router';
import { Explainer } from '@/components/ui/explainer';
import { AdminShell } from '@/features/admin/admin-ui';
import { MaturityTab } from '@/features/risks/maturity-tab';
import { RiskMapTab } from '@/features/risks/risk-map-tab';
import { useMe } from '@/features/session/session';
import { cn } from '@/lib/cn';

const TABS = [
  { key: 'mapa', label: 'Mapa', to: '/riscos' },
  { key: 'maturidade', label: 'Maturidade', to: '/riscos?aba=maturidade' },
] as const;

/**
 * Riscos (playbook do vCISO): o mapa de riscos, com a matriz 5×5 e a revisão trimestral, e o diagnóstico de maturidade
 * pelo NIST CSF 2.0. A equipe da Verax registra; o cliente vê e comenta. Quem decide é a API: a escrita pede
 * `tenants:write` (só a Verax) e o comentário, `incidents:write` (quem opera no cliente).
 */
export function RisksPage() {
  const { data: me } = useMe();
  const [params] = useSearchParams();
  const tab = params.get('aba') === 'maturidade' ? 'maturidade' : 'mapa';
  const canWrite = me?.permissions.includes('tenants:write') === true;
  const canComment = me?.permissions.includes('incidents:write') === true;
  return (
    <AdminShell title="Riscos" description="O mapa de riscos e a maturidade de segurança.">
      <Explainer about="Riscos" className="-mt-3">
        <p>
          O mapa mostra cada risco pela probabilidade e pelo impacto, de 1 a 5. O nível sai do produto dos
          dois: até 4 é baixo, até 9 médio, até 16 alto e acima disso crítico. A Verax revisa o mapa a cada
          trimestre; passados 90 dias, a revisão vence.
        </p>
        <p>
          A maturidade segue as seis funções do NIST CSF 2.0 (Governar, Identificar, Proteger, Detectar,
          Responder e Recuperar), com um nível de 0 (inexistente) a 5 (otimizado) por pergunta. O diagnóstico
          inicial e as reavaliações ficam guardados para comparar.
        </p>
      </Explainer>
      <nav aria-label="Riscos">
        <ul className="flex gap-1 border-b">
          {TABS.map((item) => (
            <li key={item.key}>
              <Link
                to={item.to}
                aria-current={tab === item.key ? 'page' : undefined}
                className={cn(
                  '-mb-px inline-flex items-center border-b-2 px-3 py-2 text-sm max-md:min-h-11',
                  'focus-visible:outline-2 focus-visible:outline-ring',
                  tab === item.key
                    ? 'border-foreground font-medium text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                {item.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      {tab === 'mapa' ? (
        <RiskMapTab canWrite={canWrite} canComment={canComment} />
      ) : (
        <MaturityTab canWrite={canWrite} />
      )}
    </AdminShell>
  );
}
