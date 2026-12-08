import { type AwsOnboarding, type AwsSource, type CloudAccount } from '@verax/shared';
import { Fragment, useEffect, useState } from 'react';
import { Pagination } from '@/components/data-table';
import { ConfirmButton } from '@/features/admin/admin-ui';
import type { SourceRetry } from '@/features/admin/aws-hooks';
import { useAwsRevokeSource } from '@/features/admin/aws-onboarding-api';
import {
  AWS_SOURCE_KIND_TEXTS,
  awsOnboardingErrorText,
  awsSourceHealthText,
  awsSourceName,
} from '@/features/admin/aws-onboarding-labels';
import {
  PermissionFix,
  RetryButton,
  RetryError,
  SensitiveTag,
  SourceCollectionNote,
  SourceLocation,
  SourceRegion,
} from '@/features/admin/aws-source-parts';
import {
  awsAuthorizedSourceAnchor,
  groupAwsSources,
  isFirstOfKind,
  isPassthroughSource,
  isReadByDefault,
} from '@/features/admin/aws-sources';
import { awsConnectionErrorHint } from '@/features/admin/labels';
import { ScrollTable, Section, Tag, ToneBadge } from '@/features/admin/aws-ui';
import { webAttacksAnchor } from '@/features/web-attacks/anchors';
import { formatGb } from '@/features/plan/plan-format';
import { cn } from '@/lib/cn';
import { formatDay, formatDuration, formatRelative } from '@/lib/format';
import { PAGE_SIZE_OPTIONS, useClientPage } from '@/lib/use-client-page';

const numberFormat = new Intl.NumberFormat('pt-BR');

/** O começo do `id` da linha de cada fonte (`awsAuthorizedSourceAnchor`). */
const ROW_PREFIX = awsAuthorizedSourceAnchor('');

/** A fonte cuja linha o endereço (`#aws-autorizada-<id>`) aponta; null se aponta outra coisa. */
function pointedIdOf(hash: string): string | null {
  const target = hash.startsWith('#') ? hash.slice(1) : hash;
  return target.startsWith(ROW_PREFIX) && target.length > ROW_PREFIX.length
    ? target.slice(ROW_PREFIX.length)
    : null;
}

/** A linha apontada e a vez do salto: o mesmo link seguido de novo (o mesmo `#`) salta de novo. */
interface Pointed {
  id: string | null;
  jump: number;
}

/**
 * A linha que as conferências apontam (`#aws-autorizada-<id>`), como o `:target` do CSS, mas valendo também para a linha
 * que só aparece depois, numa outra página da tabela: o navegador só marca como alvo o que já estava na tela quando o
 * endereço mudou. Lê o endereço ao abrir, a cada troca do `#` e a cada clique num link interno (o mesmo `#` clicado de
 * novo não troca o endereço, e a troca de aba pode tirar o `#` do endereço antes de a troca ser avisada).
 */
function usePointedSource(): Pointed {
  const [pointed, setPointed] = useState<Pointed>({ id: null, jump: 0 });
  useEffect(() => {
    const point = (hash: string) =>
      setPointed((current) => {
        const id = pointedIdOf(hash);
        // Um link que não é de linha nenhuma, sem linha apontada: nada muda (nem a tabela se redesenha).
        return id === null && current.id === null ? current : { id, jump: current.jump + 1 };
      });
    const onHashChange = (event: HashChangeEvent) => point(new URL(event.newURL).hash);
    const onClick = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null;
      const href = link?.getAttribute('href');
      if (href) point(href);
    };
    point(window.location.hash);
    window.addEventListener('hashchange', onHashChange);
    // Na captura: antes de as abas procurarem o alvo, a página dele já foi pedida.
    document.addEventListener('click', onClick, true);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
      document.removeEventListener('click', onClick, true);
    };
  }, []);
  return pointed;
}

/**
 * Os estados em que ler a fonte de novo na AWS pode destravá-la: a permissão corrigida, a leitura que voltou a dar
 * certo, a fonte parada e a que sumiu (religada ou recriada; a conferência dela pede uma descoberta da conta).
 */
const RETRYABLE_STATES: readonly AwsSource['state'][] = [
  'permission_error',
  'ingestion_error',
  'stalled',
  'source_missing',
];

function When({ at, never }: { at: string | null; never: string }) {
  return at === null ? <span className="text-muted-foreground">{never}</span> : <>{formatRelative(at)}</>;
}

/**
 * O que fazer com um bucket cadastrado manualmente que o Verax não leu: o texto de sempre da conferência da conexão,
 * que diz de qual fonte é o bucket (o `LogBucketArns` da pilha, a chave KMS, a política do bucket).
 */
function legacyBucketHint(source: AwsSource): string | null {
  const code = source.stateCode ?? source.permissionDetail;
  const legacySource = source.details.legacySource;
  if (code === null) return null;
  return awsConnectionErrorHint(legacySource === undefined ? code : `${code}:${legacySource}`);
}

/** O volume das últimas 24 horas, quando o coletor o mede. */
function Volume({ source }: { source: AwsSource }) {
  const { eventsLast24h, bytesLast24h } = source.health;
  if (eventsLast24h === null && bytesLast24h === null)
    return <span className="text-muted-foreground">—</span>;
  return (
    <>
      {eventsLast24h !== null &&
        `${numberFormat.format(eventsLast24h)} ${eventsLast24h === 1 ? 'evento' : 'eventos'}`}
      {eventsLast24h !== null && bytesLast24h !== null && ' · '}
      {bytesLast24h !== null && formatGb(bytesLast24h)}
    </>
  );
}

/**
 * "Fontes autorizadas": a tabela do acompanhamento, uma linha por fonte com a leitura valendo, a que o cliente autorizou
 * e a que a descoberta pôs na leitura por padrão ("Lida por padrão"). O estado, o último evento, a última leitura e o
 * atraso são os que a API mandou (os coletores os gravam); sem medida, a célula diz que não há, em vez de um valor
 * inventado. As ações: "Remover da leitura" (com confirmação; a fonte vai para "Fontes de log", com o "Voltar a ler") e
 * tentar de novo. O grupo de logs lido de passagem pelo worker diz isso. As fontes dos buckets cadastrados manualmente
 * aparecem aqui e mudam só no cadastro dos buckets.
 *
 * Cada linha tem um `id` (`awsAuthorizedSourceAnchor`): as conferências da conexão apontam para ele a fonte que as
 * deixa pendentes ou com falha. A linha apontada (o alvo do endereço) fica em destaque, com um contorno e a marca
 * "Apontada pela conferência", nunca só com cor.
 *
 * As fontes vêm inteiras na leitura da conta (até 2.000): a tabela é paginada no navegador (25 por página; a paginação
 * aparece depois de 10 linhas). O salto para a linha de uma fonte abre a página dela e, com a página na tela, rola até a
 * linha.
 */
export function AwsSourceMonitor({
  account,
  onboarding,
  canWrite,
  retry,
}: {
  account: CloudAccount;
  onboarding: AwsOnboarding;
  canWrite: boolean;
  retry: SourceRetry;
}) {
  const revoke = useAwsRevokeSource(account.id);
  const { authorized } = groupAwsSources(onboarding.sources);
  const active = account.status === 'active';
  const paged = useClientPage(authorized);
  const pointed = usePointedSource();
  // O salto para uma linha abre a página dela, no próprio render (sem uma tela intermediária com a página errada).
  const [followed, setFollowed] = useState(0);
  if (pointed.jump !== followed) {
    setFollowed(pointed.jump);
    const index = pointed.id === null ? -1 : authorized.findIndex((source) => source.id === pointed.id);
    if (index >= 0) paged.onPageChange(Math.floor(index / paged.pageSize) + 1);
  }
  // Com a página na tela, a linha apontada sobe para o topo (o quadro e a tela rolam até ela).
  useEffect(() => {
    if (pointed.id === null) return;
    document.getElementById(awsAuthorizedSourceAnchor(pointed.id))?.scrollIntoView({ block: 'start' });
  }, [pointed]);
  if (authorized.length === 0) return null;
  const rows = paged.rows ?? [];

  return (
    <Section id="aws-autorizadas" title="Fontes autorizadas" anchorPrefix={ROW_PREFIX}>
      <p className="text-sm text-muted-foreground">
        O que o Verax lê desta conta, com a situação de cada fonte. A leitura de cada uma começou no dia em
        que ela entrou, sem histórico. Para tirar uma fonte, use &ldquo;Remover da leitura&rdquo; na linha
        dela.
      </p>
      <RetryError retry={retry} sources={authorized} />
      {revoke.error ? (
        <p role="alert" className="text-sm text-critical-text">
          {awsOnboardingErrorText(revoke.error)}
        </p>
      ) : null}
      <ScrollTable
        caption="Saúde da coleta de cada fonte autorizada"
        className="rounded-lg"
        tableClassName="min-w-[64rem] text-sm"
        scrollKey={paged.page}
      >
        <thead className="bg-foreground/[0.03] text-left text-xs text-muted-foreground">
          <tr>
            {[
              'Fonte',
              'Região',
              'Estado',
              'Último evento',
              'Última leitura',
              'Atraso',
              'Volume (24 h)',
              'Ações',
            ].map((header) => (
              <th key={header} scope="col" className="whitespace-nowrap px-3 py-2 font-medium">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {rows.map((source, index) => {
            const health = awsSourceHealthText(source);
            const legacy = source.origin === 'legacy';
            const name = awsSourceName(source);
            const label = `${AWS_SOURCE_KIND_TEXTS[source.kind].label} ${name}`.trim();
            const retryable = RETRYABLE_STATES.includes(source.state);
            const isPointed = source.id === pointed.id;
            return (
              <Fragment key={source.id}>
                <tr
                  id={awsAuthorizedSourceAnchor(source.id)}
                  className={cn(
                    'scroll-mt-4 border-t',
                    isPointed && 'bg-low/10 outline-2 -outline-offset-2 outline-ring',
                  )}
                >
                  <th scope="row" className="min-w-64 space-y-1 px-3 py-2 text-left align-top font-normal">
                    {isPointed && <p className="text-xs font-semibold">Apontada pela conferência</p>}
                    <p>
                      <span className="font-medium">{AWS_SOURCE_KIND_TEXTS[source.kind].label}</span>
                      {name !== '' && (
                        <>
                          {' · '}
                          <span className="font-mono text-xs wrap-anywhere">{name}</span>
                        </>
                      )}
                    </p>
                    <p className="flex flex-wrap gap-1">
                      {legacy && <Tag>Cadastrada manualmente</Tag>}
                      {isReadByDefault(source) && <Tag>Lida por padrão</Tag>}
                      {isPassthroughSource(source) && <Tag>Lida de passagem</Tag>}
                      {source.sensitive && <SensitiveTag />}
                    </p>
                    <SourceLocation source={source} />
                    {/* Como o tipo é coletado: uma vez em cada página, na primeira fonte do tipo (E-04). */}
                    {!legacy && isFirstOfKind(rows, index) && <SourceCollectionNote source={source} />}
                    {source.collectFrom !== null && (
                      <p className="text-xs text-muted-foreground">
                        Coleta desde {formatDay(source.collectFrom)}
                      </p>
                    )}
                    {source.kind === 'elb_logs' && source.collectable && (
                      <p className="text-xs">
                        <a
                          href={`#${webAttacksAnchor(source.id)}`}
                          className="underline"
                          aria-label={`Ver em Ataques web: ${name}`}
                        >
                          Ver em Ataques web
                        </a>
                      </p>
                    )}
                  </th>
                  <td className="whitespace-nowrap px-3 py-2 align-top">
                    <SourceRegion region={source.region} />
                  </td>
                  <td className="min-w-44 space-y-1 px-3 py-2 align-top">
                    <ToneBadge tone={health.tone}>{health.label}</ToneBadge>
                    {health.detail !== null && (
                      <p className="text-xs text-muted-foreground">{health.detail}</p>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 align-top">
                    <When at={source.health.lastEventAt} never="nenhum ainda" />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 align-top">
                    <When at={source.health.lastSyncAt} never="nenhuma ainda" />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 align-top">
                    {source.health.lagSeconds === null ? (
                      <span className="text-muted-foreground">sem medida</span>
                    ) : (
                      formatDuration(source.health.lagSeconds)
                    )}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 align-top">
                    <Volume source={source} />
                  </td>
                  <td className="min-w-40 space-y-2 px-3 py-2 align-top">
                    {legacy ? (
                      <p className="text-xs text-muted-foreground">
                        Muda em{' '}
                        <a href="#aws-buckets" className="underline">
                          Avançado: buckets fora do padrão
                        </a>
                        .
                      </p>
                    ) : canWrite ? (
                      <>
                        {retryable && active && (
                          <RetryButton source={source} retry={retry} label="Tentar de novo" />
                        )}
                        <ConfirmButton
                          label="Remover da leitura"
                          ariaLabel={`Remover da leitura: ${label}`}
                          size="sm"
                          confirmLabel="Confirmar a remoção"
                          busy={revoke.isPending}
                          warning="O Verax para de ler esta fonte, e ela não volta sozinha. Os alertas e incidentes já abertos continuam. Para voltar, use Voltar a ler, em Fontes de log (a leitura recomeça nesse dia, sem histórico)."
                          onConfirm={() => revoke.mutate(source.id)}
                        />
                      </>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </td>
                </tr>
                {source.state === 'permission_error' && !legacy && (
                  <tr>
                    <td colSpan={8} className="px-3 pb-3">
                      <PermissionFix
                        source={source}
                        account={account}
                        onboarding={onboarding}
                        again="Tentar de novo"
                      />
                    </td>
                  </tr>
                )}
                {source.state === 'permission_error' && legacy && (
                  <tr>
                    <td colSpan={8} className="px-3 pb-3 text-xs">
                      {legacyBucketHint(source) ?? 'O Verax não conseguiu ler este bucket.'} Corrija e clique
                      em Verificar conexão.
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </ScrollTable>
      {authorized.length > (PAGE_SIZE_OPTIONS[0] ?? 10) && <Pagination {...paged} touch />}
    </Section>
  );
}
