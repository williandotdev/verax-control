import {
  type AwsOnboarding,
  type AwsSource,
  type CloudAccount,
  isAwsSourceRegionExcluded,
} from '@verax/shared';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field } from '@/components/ui/field';
import type { SourceRetry } from '@/features/admin/aws-hooks';
import {
  AWS_LOG_GROUP_CATEGORY_LABELS,
  AWS_SOURCE_COLLECTION_NOTES,
  AWS_SOURCE_OUT_REASON_BADGES,
} from '@/features/admin/aws-onboarding-labels';
import {
  PermissionFix,
  ReadSourceButton,
  RetryButton,
  SourceNotes,
  SourceOutReason,
  SourceRegion,
} from '@/features/admin/aws-source-parts';
import {
  type AwsExcludedRegions,
  awsSourceGroup,
  awsSourceOutReason,
  type AwsSourceOutReason,
  isAuthorizableSource,
  isInExcludedRegion,
  matchesLogGroupSearch,
} from '@/features/admin/aws-sources';
import { Notice, ToneBadge } from '@/features/admin/aws-ui';
import { formatGb } from '@/features/plan/plan-format';
import { formatDate, plural } from '@/lib/format';

/** Quantos grupos a lista mostra de cada vez: uma conta pode ter centenas. */
const PAGE = 25;

/**
 * Por que o grupo está fora da leitura, numa marca: a região dele fora da leitura, tirado por alguém, sem permissão,
 * fora da leitura por padrão (com o motivo: ruído, cópia da trilha, volume alto à espera do leitor de passagem), fora
 * pelo teto de leitura da conta, ou livre para ler.
 */
function readingState(
  source: AwsSource,
  sources: readonly AwsSource[],
  excluded: AwsExcludedRegions,
): { tone: 'ok' | 'idle' | 'medium'; text: string; reason?: AwsSourceOutReason } {
  if (isInExcludedRegion(source, excluded)) {
    return { tone: 'idle', text: AWS_SOURCE_OUT_REASON_BADGES.region_excluded, reason: 'region_excluded' };
  }
  if (source.authorization.revokedAt !== null) return { tone: 'idle', text: 'removido da leitura' };
  if (awsSourceGroup(source) === 'needs_permission')
    return { tone: 'medium', text: 'sem permissão de leitura' };
  const reason = awsSourceOutReason(source, sources, excluded);
  if (reason !== null) {
    return {
      tone: reason === 'read_limit' ? 'medium' : 'idle',
      text: AWS_SOURCE_OUT_REASON_BADGES[reason],
      reason,
    };
  }
  return { tone: 'ok', text: 'pode ser lido' };
}

/** O que a descoberta sabe do grupo, numa linha: a região, o tamanho guardado, a retenção e a categoria. */
function LogGroupFacts({ source }: { source: AwsSource }) {
  const { storedBytes, retentionDays, category } = source.details;
  return (
    <p className="text-xs text-muted-foreground">
      <SourceRegion region={source.region} />
      {' · '}
      {storedBytes === undefined ? 'tamanho não lido' : `${formatGb(storedBytes)} guardados`}
      {retentionDays !== undefined && (
        <>
          {' · '}
          {retentionDays === null
            ? 'sem prazo de retenção'
            : `retenção de ${plural(retentionDays, 'dia', 'dias')}`}
        </>
      )}
      {category !== undefined && <> · {AWS_LOG_GROUP_CATEGORY_LABELS[category]}</>}
    </p>
  );
}

/**
 * Os grupos do CloudWatch Logs fora da leitura (decisão de 04/12/2026: com a pilha do modelo 6, todo grupo que o Verax
 * lê entra na leitura por padrão). Aqui ficam os que alguém tirou da leitura, os que nascem fora (métricas e saída de
 * build, a cópia de uma trilha já lida pelo bucket, os de volume alto enquanto o leitor de passagem deles não existe),
 * os que não couberam no teto de leitura da conta e os que ainda precisam de permissão (a pilha de antes, que só lia o
 * grupo etiquetado). Cada um diz o motivo. Podem ser centenas: a
 * lista tem busca (pelo nome ou pela região) e mostra uma página por vez. Cada grupo tem o "Ler" ("Voltar a ler", no
 * que foi tirado), um a um, e ainda pode ser marcado para a autorização em lote; não existe "marcar todos", porque log
 * de aplicação pode trazer dado pessoal. O que não pode ser lido diz o que falta.
 */
export function AwsLogGroupList({
  account,
  onboarding,
  excluded,
  logGroups,
  picked,
  onToggle,
  canAuthorize,
  retry,
  read,
}: {
  account: CloudAccount;
  onboarding: AwsOnboarding;
  /** As regiões fora da leitura da conta: os grupos delas dizem o motivo e não têm "Ler". */
  excluded: AwsExcludedRegions;
  logGroups: readonly AwsSource[];
  picked: ReadonlySet<string>;
  onToggle: (sourceId: string) => void;
  canAuthorize: boolean;
  retry: SourceRetry;
  /** "Ler" e "Voltar a ler" de um grupo só; o pedido em curso desliga os botões. */
  read: { busy: boolean; onRead: (source: AwsSource) => void };
}) {
  const [search, setSearch] = useState('');
  const [onlyRemoved, setOnlyRemoved] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const matches = logGroups.filter(
    (source) =>
      matchesLogGroupSearch(source, search) && (!onlyRemoved || source.authorization.revokedAt !== null),
  );
  // Os que já podem ser marcados vêm primeiro; dentro de cada parte, a ordem da lista (região e nome).
  const ordered = [
    ...matches.filter((source) => isAuthorizableSource(source, excluded)),
    ...matches.filter((source) => !isAuthorizableSource(source, excluded)),
  ];
  const visible = ordered.slice(0, limit);
  const pickedCount = logGroups.filter((source) => picked.has(source.id)).length;
  // A autorização dos grupos desligada na pilha trava todos de uma vez: o aviso vem antes da lista.
  const capabilityOff = logGroups.some((source) => source.permissionDetail === 'capability_off');

  return (
    <div className="space-y-3">
      <Notice tone="medium" title="Logs de aplicação podem conter dados pessoais.">
        <p>
          O Verax lê de passagem e guarda só o alerta e a evidência mínima que o explica, nunca o log bruto.
          Cada grupo entra e sai da leitura um a um, aqui no painel, sem comando na AWS: o que você tirar não
          volta sozinho.
        </p>
        <p>{AWS_SOURCE_COLLECTION_NOTES.cloudwatch_log_group}</p>
      </Notice>
      {capabilityOff && (
        <Notice tone="medium" title="A leitura de grupos de logs está desligada na pilha.">
          <p>
            Enquanto a autorização &ldquo;Grupos do CloudWatch Logs da conta&rdquo; estiver desligada, nenhum
            grupo pode ser lido. Para ligar, vá em{' '}
            <a href="#aws-pilha" className="underline">
              {onboarding.credentialMode === 'access_key'
                ? 'Atualize as políticas do usuário de leitura'
                : 'Atualize a pilha'}
            </a>
            .
          </p>
        </Notice>
      )}
      <div className="flex flex-wrap items-end gap-3">
        <Field
          label="Buscar grupo de logs"
          hint="Pelo nome ou pela região."
          type="search"
          value={search}
          onChange={(event) => {
            setSearch(event.target.value);
            setLimit(PAGE);
          }}
          className="min-w-56 flex-1"
          autoComplete="off"
          spellCheck={false}
        />
        <label className="flex items-center gap-2 pb-6 text-sm">
          <input
            type="checkbox"
            className="size-4"
            checked={onlyRemoved}
            onChange={(event) => {
              setOnlyRemoved(event.target.checked);
              setLimit(PAGE);
            }}
          />
          Só os removidos da leitura
        </label>
      </div>
      <p role="status" className="text-xs text-muted-foreground">
        {matches.length === 0
          ? 'Nenhum grupo com esse filtro.'
          : `Mostrando ${Math.min(limit, matches.length)} de ${plural(matches.length, 'grupo', 'grupos')}.`}
        {pickedCount > 0 && ` ${plural(pickedCount, 'marcado', 'marcados')} para autorizar.`}
      </p>
      {visible.length > 0 && (
        <ul aria-label="Grupos do CloudWatch Logs" className="divide-y rounded-field border text-sm">
          {visible.map((source) => {
            const selectable = isAuthorizableSource(source, excluded);
            const fieldId = `aws-grupo-${source.id}`;
            const tag = readingState(source, onboarding.sources, excluded);
            const needsPermission = awsSourceGroup(source) === 'needs_permission';
            return (
              <li key={source.id} className="flex items-start gap-2 px-3 py-2">
                {canAuthorize && selectable ? (
                  <input
                    id={fieldId}
                    type="checkbox"
                    className="mt-0.5 size-4 shrink-0"
                    checked={picked.has(source.id)}
                    onChange={() => onToggle(source.id)}
                  />
                ) : (
                  <span aria-hidden className="size-4 shrink-0" />
                )}
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    {canAuthorize && selectable ? (
                      <label htmlFor={fieldId} className="break-all font-mono text-xs">
                        {source.name}
                      </label>
                    ) : (
                      <span className="break-all font-mono text-xs">{source.name}</span>
                    )}
                    <ToneBadge tone={tag.tone}>
                      <span className="text-xs">{tag.text}</span>
                    </ToneBadge>
                  </p>
                  <LogGroupFacts source={source} />
                  <SourceNotes
                    source={source}
                    omit={[
                      'tag_required',
                      'stack_update_required',
                      // O motivo de ficar fora (logo abaixo) já fala do volume.
                      ...(tag.reason === 'high_volume' || tag.reason === 'no_passthrough_reader'
                        ? (['high_volume'] as const)
                        : []),
                    ]}
                  />
                  <SourceOutReason source={source} sources={onboarding.sources} excluded={excluded} />
                  {source.authorization.revokedAt !== null && !isAwsSourceRegionExcluded(source) && (
                    <p className="text-xs text-muted-foreground">
                      Removido da leitura em {formatDate(source.authorization.revokedAt)}.
                    </p>
                  )}
                  {canAuthorize && selectable && (
                    <ReadSourceButton source={source} busy={read.busy} onRead={read.onRead} />
                  )}
                  {source.missingSince !== null && (
                    <p className="text-xs text-muted-foreground">
                      A última descoberta não achou mais este grupo na conta.
                    </p>
                  )}
                  {needsPermission && (
                    <details className="space-y-1.5">
                      <summary className="cursor-pointer text-xs">Como liberar a leitura deste grupo</summary>
                      <PermissionFix
                        source={source}
                        account={account}
                        onboarding={onboarding}
                        retry={
                          canAuthorize && !isInExcludedRegion(source, excluded) ? (
                            <RetryButton source={source} retry={retry} />
                          ) : undefined
                        }
                      />
                    </details>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {matches.length > limit && (
        <Button type="button" variant="secondary" size="sm" onClick={() => setLimit(limit + PAGE)}>
          Mostrar mais {Math.min(PAGE, matches.length - limit)}
        </Button>
      )}
    </div>
  );
}
