import { type WafBlockSettings, type WafVeraxBlock, wafVeraxRuleJson } from '@verax/shared';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice, Tag } from '@/components/ui/status';
import { errorMessage } from '@/lib/errors';
import { formatRelative, formatTimestamp } from '@/lib/format';
import { WAF_STEP_LABELS } from './labels';
import {
  useUndoAllVeraxBlocks,
  useUndoVeraxBlock,
  useUpdateWafBlockSettings,
  useVeraxBlocks,
  useWafBlockSettings,
} from './waf-blocking-api';

const STATE_LABELS: Readonly<Record<WafVeraxBlock['state'], string>> = {
  pending: 'Aguardando a escrita',
  active: 'Na lista',
  removing: 'Saindo da lista',
  removed: 'Fora da lista',
  failed: 'Falhou',
};

const REASON_LABELS: Readonly<Record<NonNullable<WafVeraxBlock['removalReason']>, string>> = {
  expired: 'prazo vencido',
  undo: 'desfeito',
  undo_all: 'desfeito com "Desfazer tudo"',
  canary: 'desfeito pelo canário',
  breaker: 'desfeito pelo disjuntor',
};

/** Como ligar: a pilha, a regra (começando por contar) e onde ela entra na Web ACL. */
function Setup({ settings }: { settings: WafBlockSettings }) {
  const update = useUpdateWafBlockSettings();
  return (
    <div className="space-y-3 rounded-field border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Como ligar o bloqueio com aprovação</h3>
        {settings.canChange && settings.nodeEnabled && (
          <Button
            size="sm"
            variant={settings.tenantEnabled ? 'ghost' : 'secondary'}
            disabled={update.isPending}
            onClick={() => update.mutate({ enabled: !settings.tenantEnabled })}
          >
            {settings.tenantEnabled ? 'Desligar para este cliente' : 'Ligar para este cliente'}
          </Button>
        )}
      </div>
      {!settings.nodeEnabled && (
        <Notice tone="idle" title="Desligado no servidor">
          <p>O bloqueio com aprovação nasce desligado. A equipe da Verax liga no servidor deste cliente.</p>
        </Notice>
      )}
      {update.error && <p className="text-critical-text">{errorMessage(update.error)}</p>}
      <ol className="list-decimal space-y-2 pl-5">
        <li>
          Crie a pilha <code>verax-control-blocker</code> na conta e na região da Web ACL (no CloudFront, em
          us-east-1, com o escopo CLOUDFRONT). Ela cria só as listas da Verax e um papel que altera só essas
          listas.
        </li>
        <li>
          Na sua Web ACL, crie a regra abaixo <strong>depois das liberações por lista de IPs</strong> (o
          escritório, a CDN) e antes das liberações amplas (por país). Ela começa contando (Count): nada é
          barrado.
        </li>
        <li>Quando os IPs contados estiverem certos, troque a ação da regra para Block: é o degrau 2.</li>
      </ol>
      {settings.accounts.map((account) => (
        <div key={account.accountId} className="space-y-2 border-t pt-2">
          <p className="font-medium">
            Conta {account.accountId}
            {account.region && ` · ${account.region}`}{' '}
            <Tag>
              {account.blocker === 'ready'
                ? 'Pilha pronta'
                : account.blocker === 'missing'
                  ? 'Sem a pilha'
                  : account.blocker === 'error'
                    ? 'Pilha com erro'
                    : 'Pilha não conferida'}
            </Tag>
          </p>
          {account.rules.map((rule) => (
            <Notice
              key={`${rule.webAclName}-${rule.ruleName}`}
              tone={
                rule.allowRulesAfter.length > 0 ? 'high' : rule.broadAllowsBefore.length > 0 ? 'medium' : 'ok'
              }
              title={`${rule.webAclName}/${rule.ruleName}: ${rule.step ? WAF_STEP_LABELS[rule.step] : 'sem ação'}`}
            >
              {rule.allowRulesAfter.length > 0 && (
                <p>
                  Mova a regra para depois de {rule.allowRulesAfter.join(', ')}: um IP liberado seria barrado.
                </p>
              )}
              {rule.broadAllowsBefore.length > 0 && (
                <p>
                  {rule.broadAllowsBefore.join(', ')} vem antes: o tráfego liberado por ela não chega à regra
                  da Verax.
                </p>
              )}
            </Notice>
          ))}
          {account.blockSetArns && account.rules.length === 0 && (
            <details>
              <summary className="cursor-pointer">
                A regra para colar (editor de JSON da regra, no console do WAF)
              </summary>
              <pre className="mt-2 overflow-x-auto rounded bg-foreground/5 p-2 text-xs">
                {wafVeraxRuleJson(account.blockSetArns, account.suggestedPriority ?? 0)}
              </pre>
            </details>
          )}
        </div>
      ))}
    </div>
  );
}

/**
 * A parte da Verax na tela Bloqueios: as entradas que a Verax pôs nas listas dela (com quem aprovou, o prazo e o
 * estado), "Desfazer" em cada uma e "Desfazer tudo", e como ligar (a pilha, a regra e o degrau atual).
 */
export function VeraxBlocksSection() {
  const settings = useWafBlockSettings();
  const [state, setState] = useState<'open' | 'closed'>('open');
  const blocks = useVeraxBlocks(state);
  const undo = useUndoVeraxBlock();
  const undoAll = useUndoAllVeraxBlocks();
  const [confirmAll, setConfirmAll] = useState(false);
  if (settings.data === null || settings.data === undefined) return null;
  const items = blocks.data?.items ?? [];
  const open = state === 'open';
  return (
    <section className="space-y-3" aria-labelledby="bloqueios-verax">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="bloqueios-verax" className="text-lg font-semibold">
          Bloqueios aprovados na Verax
        </h2>
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={() => setState(open ? 'closed' : 'open')}>
            {open ? 'Ver os que já saíram' : 'Ver os que estão na lista'}
          </Button>
          {open && settings.data.canChange && items.length > 0 && (
            <Button size="sm" variant="secondary" onClick={() => setConfirmAll(true)}>
              Desfazer tudo
            </Button>
          )}
        </div>
      </div>
      {items.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {open ? 'Nenhum IP na lista da Verax.' : 'Nenhum bloqueio da Verax saiu da lista ainda.'}
        </p>
      ) : (
        <ul className="divide-y rounded-field border text-sm" aria-label="Bloqueios da Verax">
          {items.map((block) => (
            <li key={block.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
              <span className="min-w-0">
                <span className="font-mono text-xs break-all">{block.ip}</span>{' '}
                <Tag>{STATE_LABELS[block.state]}</Tag>
                {block.sharedConfirmed && <Tag>IP compartilhado, confirmado</Tag>}
                <span className="block text-xs text-muted-foreground">
                  Aprovado {formatRelative(block.approvedAt)}
                  {block.state === 'active' || block.state === 'pending'
                    ? ` · sai ${formatRelative(block.expiresAt)}`
                    : block.removedAt
                      ? ` · saiu ${formatRelative(block.removedAt)}${block.removalReason ? ` (${REASON_LABELS[block.removalReason]})` : ''}`
                      : ''}
                  {block.lastError && ` · último erro: ${block.lastError}`}
                </span>
              </span>
              {settings.data?.canChange && (block.state === 'active' || block.state === 'pending') && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={undo.isPending}
                  onClick={() => undo.mutate(block.id)}
                  title={`Tirar ${block.ip} da lista (prazo: ${formatTimestamp(block.expiresAt)})`}
                >
                  Desfazer
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {undo.error && <p className="text-sm text-critical-text">{errorMessage(undo.error)}</p>}
      <Setup settings={settings.data} />
      <ConfirmDialog
        open={confirmAll}
        onOpenChange={setConfirmAll}
        title="Desfazer todos os bloqueios da Verax"
        description="Todos os IPs saem da lista da Verax em até um minuto. As suas listas e regras não mudam."
        confirmLabel="Desfazer tudo"
        busyLabel="Desfazendo…"
        danger
        busy={undoAll.isPending}
        error={undoAll.error ? errorMessage(undoAll.error) : null}
        onConfirm={() => undoAll.mutate(undefined, { onSuccess: () => setConfirmAll(false) })}
      />
    </section>
  );
}
