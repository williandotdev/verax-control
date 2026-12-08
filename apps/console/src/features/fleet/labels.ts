import type { ExclusionReason, NodeKind, NodeState, ReleaseStatus, RolloutState } from './api';

export const ROLLOUT_STATE_LABELS: Readonly<Record<RolloutState, string>> = {
  running: 'Andando',
  paused: 'Parada',
  paused_on_failure: 'Parada na falha',
  completed: 'Concluída',
  aborted: 'Abortada',
};

export const NODE_STATE_LABELS: Readonly<Record<NodeState, string>> = {
  pending: 'Na fila',
  updating: 'Atualizando no host',
  checking: 'Conferindo a API',
  publishing: 'Publicando o painel',
  done: 'Atualizado',
  failed: 'Falhou',
  skipped: 'Pulado',
  reverted: 'Voltou de versão',
};

export const RELEASE_STATUS_LABELS: Readonly<Record<ReleaseStatus, string>> = {
  ok: 'Conferida, com o painel',
  panel_missing: 'Sem o bundle do painel',
  invalid: 'Assinatura ou manifesto recusados',
  unavailable: 'Bucket sem resposta',
};

export const EXCLUSION_LABELS: Readonly<Record<ExclusionReason, string>> = {
  cell_closed: 'Célula fechada',
  cell_without_node: 'Célula sem a VM no registro',
  cell_without_address: 'Célula sem cliente nem painel da equipe',
  tenant_stopped: 'Nó parado (cliente suspenso ou VM desligada)',
  tenant_without_node: 'Cliente ainda sem nó',
  node_not_running: 'EC2 desligada ou sem o agente do SSM',
  demo_unconfigured: 'Demonstração sem o bucket e a distribuição na configuração',
};

export const NODE_KIND_LABELS: Readonly<Record<NodeKind, string>> = {
  cell: 'Célula',
  dedicated: 'Dedicado',
  demo: 'Demonstração',
};

/** As ondas: na GCP, a célula da Verax, as outras células e os dedicados; na AWS, a Verax, a Demonstração e os clientes. */
export const WAVE_LABELS: Readonly<Record<number, string>> = {
  0: 'Onda 0: Verax (canária)',
  1: 'Onda 1: Demonstração e outras células',
  2: 'Onda 2: nós dedicados dos clientes',
};

/** O estado que o host relatou (`verax/update-state`), em português. */
const HOST_STATES: Readonly<Record<string, string>> = {
  accepted: 'pedido recebido',
  waiting_window: 'esperando a janela',
  waiting_install: 'esperando a instalação',
  downloading: 'baixando a versão',
  verifying: 'conferindo a assinatura',
  pulling: 'baixando as imagens',
  backing_up: 'fazendo o backup',
  installing: 'instalando',
  checking: 'conferindo o nó',
  ok: 'pronto',
  failed: 'falhou antes de mexer no nó',
  rolling_back: 'voltando para a versão de antes',
  rolled_back: 'voltou para a versão de antes',
  rollback_failed: 'a volta também falhou',
};

export function hostStateLabel(state: string | undefined): string | undefined {
  return state === undefined ? undefined : (HOST_STATES[state] ?? state);
}

/** O que fazer com cada código de falha de um nó (o código vem do motor ou do host). */
export function failureHint(code: string): string {
  if (code.startsWith('node_rolled_back:')) {
    return 'O host voltou sozinho para a versão de antes. Veja o motivo no código e retome ou pule o nó.';
  }
  if (code.startsWith('node_rollback_failed:')) {
    return 'Nem a versão de antes subiu: entre no nó (journalctl -u verax-update) antes de qualquer outra coisa.';
  }
  if (code.startsWith('node_failed:')) {
    // No nó na AWS, depois dos dois-pontos vem o código do instalador (ou o estado do SSM, se ele nem rodou).
    return 'O nó não ficou na versão nova. O código depois de "node_failed:" diz o motivo; no nó na AWS, a saída completa está no comando do SSM.';
  }
  if (code === 'update_timeout')
    return 'O host não respondeu no prazo: a VM está ligada e com o atualizador?';
  if (code === 'health_failed') return 'A API pública do nó não respondeu depois da atualização.';
  if (code.startsWith('firebase_')) return 'O painel não foi publicado no Firebase.';
  if (code.startsWith('compute_')) return 'O cp-worker não conseguiu gravar o pedido na VM (permissão?).';
  if (code === 'aws_rollback_unsupported')
    return 'O nó na AWS não volta de versão pela frota: restaure o backup do nó (runbook do nó na AWS).';
  if (code === 'aws_window_unsupported') return 'Na AWS a atualização não espera janela: promova sem janela.';
  if (code === 'release_without_installer')
    return 'A versão não traz o instalador: o nó na AWS não tem como se atualizar.';
  if (code === 'demo_bundle_missing')
    return 'A versão não traz o build de demonstração (a partir da node-v1.8.0).';
  if (code === 'panel_function_outdated')
    return 'A CSP desta versão mudou: gere a função viewer-response e aplique o infra/aws/envs/panel antes.';
  if (code === 'aws_credentials_unavailable')
    return 'O cp-worker está sem a credencial da frota: confira o timer verax-cp-fleet-credentials na VM.';
  if (
    code.startsWith('ssm_') ||
    code.startsWith('s3_') ||
    code.startsWith('cloudfront_') ||
    code.startsWith('tagging_')
  )
    return 'A AWS recusou a chamada da frota (permissão dos papéis da frota?).';
  return 'Veja o código e o runbook.';
}
