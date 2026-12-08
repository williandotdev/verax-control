import type { AwsAccountRegion, AwsAccountRegions, AwsSource, CloudAccount } from '@verax/shared';
import { ErrorState, LoadingState } from '@/components/states';
import { Button } from '@/components/ui/button';
import { ConfirmButton } from '@/features/admin/admin-ui';
import { AWS_REGIONS_SECTION_ID } from '@/features/admin/aws-account-view';
import { useAwsExcludeRegion, useAwsIncludeRegion } from '@/features/admin/aws-onboarding-api';
import {
  AWS_SOURCE_KIND_TEXTS,
  awsOnboardingErrorText,
  awsRegionName,
  awsSourceName,
} from '@/features/admin/aws-onboarding-labels';
import { isAuthorizedSource } from '@/features/admin/aws-sources';
import { ScrollTable, Section, ToneBadge } from '@/features/admin/aws-ui';
import { formatDate, plural } from '@/lib/format';

/** Quantas fontes lidas a confirmação cita pelo nome; as demais entram só na contagem. */
const NAMED_SOURCES = 6;

/** As fontes da região que estão na leitura agora (as do cadastro manual não têm região e não saem). */
function readSourcesIn(region: string, sources: readonly AwsSource[]): AwsSource[] {
  return sources.filter(
    (source) => source.origin !== 'legacy' && source.region === region && isAuthorizedSource(source),
  );
}

function sourceLabel(source: AwsSource): string {
  return `${AWS_SOURCE_KIND_TEXTS[source.kind].label} ${awsSourceName(source)}`.trim();
}

/**
 * O que deixa de ser lido ao tirar a região: as fontes dela na leitura (pelo nome, as primeiras), a trilha de todas as
 * regiões que fica nela (o caso que mais surpreende: os eventos das outras regiões chegam por ela) e os balanceadores,
 * que não voltam sozinhos com a região.
 */
function ExcludeWarning({ region, sources }: { region: string; sources: readonly AwsSource[] }) {
  const read = readSourcesIn(region, sources);
  const named = read.slice(0, NAMED_SOURCES).map(sourceLabel);
  const rest = read.length - named.length;
  const trails = read.filter((source) => source.kind === 'cloudtrail' && source.details.multiRegion === true);
  const balancers = read.some((source) => source.kind === 'elb_logs');
  return (
    <>
      {read.length === 0
        ? 'Nenhuma fonte desta região está na leitura agora.'
        : `Saem da leitura ${plural(read.length, 'fonte', 'fontes')} desta região: ${named.join('; ')}${rest > 0 ? ` e mais ${rest}` : ''}.`}{' '}
      O Verax deixa de chamar a AWS em {region} (descoberta e coletores) até a região voltar, e o que
      acontecer nela nesse meio-tempo não é lido.
      {trails.length > 0 &&
        ` Atenção: ${trails.map(awsSourceName).join(', ')} é ${trails.length === 1 ? 'uma trilha' : 'trilhas'} de todas as regiões guardada${trails.length === 1 ? '' : 's'} nesta: os eventos das outras regiões que chegam por ela também deixam de ser lidos.`}
      {balancers &&
        ' Os balanceadores não voltam sozinhos com a região: depois de devolvê-la, peça a estimativa de volume e leia cada um de novo, em Fora da leitura.'}
    </>
  );
}

/** "N fontes · M lidas", ou o que falta dizer quando não há fonte na região. */
function sourcesText(item: AwsAccountRegion): string {
  if (item.sources === 0) return 'nenhuma fonte encontrada';
  return `${plural(item.sources, 'fonte', 'fontes')} · ${plural(item.readSources, 'lida', 'lidas')}`;
}

/**
 * A aba "Regiões" da conta AWS: cada região em que a conta tem algo (o que a descoberta achou, as regiões do cadastro e
 * as que estão fora), se é lida, quantas fontes tem e quantas estão na leitura. Quem pode mudar a conta tira uma região
 * inteira da leitura (com a confirmação do que deixa de ser lido) ou a devolve; quem só lê vê a lista.
 *
 * O que a lista mostra sai da API (`GET …/aws/regions`), e cada escrita responde com a lista já gravada: a tela não
 * adianta estado. Tirar e devolver ficam na trilha (`cloud_account.aws_region_excluded` e `…_included`).
 */
export function AwsRegionsPanel({
  account,
  sources,
  canWrite,
  query,
}: {
  account: CloudAccount;
  sources: readonly AwsSource[];
  canWrite: boolean;
  /** A lista de regiões (`useAwsRegions`), lida por quem monta as abas: é ela que conta as regiões fora da leitura. */
  query: {
    data: AwsAccountRegions | null | undefined;
    error: unknown;
    refetch: () => unknown;
  };
}) {
  const exclude = useAwsExcludeRegion(account.id);
  const include = useAwsIncludeRegion(account.id);
  const busy = exclude.isPending || include.isPending;
  const active = account.status === 'active';
  const failure = exclude.error ?? include.error;

  let body;
  if (query.data === undefined) {
    body = query.error ? (
      <ErrorState error={query.error} onRetry={() => void query.refetch()} />
    ) : (
      <LoadingState rows={3} label="Carregando as regiões da conta" />
    );
  } else if (query.data === null) {
    body = (
      <p className="text-sm text-muted-foreground">
        Esta versão do servidor do Verax ainda não separa a leitura por região.
      </p>
    );
  } else if (query.data.regions.length === 0) {
    body = (
      <p className="text-sm text-muted-foreground">
        As regiões da conta aparecem aqui quando a descoberta terminar.
      </p>
    );
  } else {
    const regions = query.data.regions;
    body = (
      <ScrollTable
        caption="Regiões da conta e a leitura de cada uma"
        className="rounded-lg"
        tableClassName="min-w-[44rem] text-sm"
      >
        <thead className="bg-foreground/[0.03] text-left text-xs text-muted-foreground">
          <tr>
            {['Região', 'Situação', 'Fontes', ...(canWrite ? ['Ações'] : [])].map((header) => (
              <th key={header} scope="col" className="whitespace-nowrap px-3 py-2 font-medium">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {regions.map((item) => {
            const name = awsRegionName(item.region);
            return (
              <tr key={item.region} className="border-t">
                <th scope="row" className="px-3 py-2 text-left align-top font-normal">
                  <p className="font-mono text-xs">{item.region}</p>
                  {name !== null && <p className="text-xs text-muted-foreground">{name}</p>}
                </th>
                <td className="space-y-1 px-3 py-2 align-top">
                  {item.read ? (
                    <ToneBadge tone="ok">lida</ToneBadge>
                  ) : (
                    <>
                      <ToneBadge tone="idle">fora da leitura</ToneBadge>
                      {item.excludedAt !== null && (
                        <p className="text-xs text-muted-foreground">desde {formatDate(item.excludedAt)}</p>
                      )}
                    </>
                  )}
                </td>
                <td className="whitespace-nowrap px-3 py-2 align-top">{sourcesText(item)}</td>
                {canWrite && (
                  <td className="px-3 py-2 align-top">
                    {item.read ? (
                      <ConfirmButton
                        label="Tirar da leitura"
                        ariaLabel={`Tirar da leitura: ${item.region}`}
                        confirmLabel={busy ? 'Salvando…' : `Confirmar: tirar ${item.region}`}
                        size="sm"
                        busy={busy}
                        warning={<ExcludeWarning region={item.region} sources={sources} />}
                        onConfirm={() => {
                          include.reset();
                          exclude.mutate(item.region);
                        }}
                      />
                    ) : active ? (
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        aria-label={`Devolver à leitura: ${item.region}`}
                        disabled={busy}
                        onClick={() => {
                          exclude.reset();
                          include.mutate(item.region);
                        }}
                      >
                        Devolver à leitura
                      </Button>
                    ) : (
                      <p className="text-xs text-muted-foreground">
                        Reative o monitoramento para devolver a região.
                      </p>
                    )}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </ScrollTable>
    );
  }

  return (
    <Section id={AWS_REGIONS_SECTION_ID} title="Regiões">
      <p className="text-sm text-muted-foreground">
        O Verax lê todas as regiões da conta. Tirar uma região da leitura para tudo o que ele lê nela: as
        fontes da região saem de &ldquo;Fontes lidas&rdquo; e aparecem em &ldquo;Fora da leitura&rdquo;, com o
        motivo, e a descoberta e os coletores deixam de chamar a AWS nela. Ao devolver, as fontes que saíram
        com a região voltam a ser lidas a partir de hoje, sem o período em que ela ficou fora.
      </p>
      {!canWrite && (
        <p className="text-sm text-muted-foreground">Quem administra as contas tira e devolve regiões.</p>
      )}
      {failure ? (
        <p role="alert" className="text-sm text-critical-text">
          {awsOnboardingErrorText(failure)}
        </p>
      ) : null}
      {body}
    </Section>
  );
}
