import type { AiKeyView, TenantAiView } from '@/features/detection-ai/api';
import type { FakeResponse } from './fake-log-sources';

/**
 * A IA nos casos de uso na API simulada do console: imita `apps/control-plane/src/detection-ai/admin-detection-ai.*`.
 * A chave "cadastrada" fica só com o final (como o plano de controle mostra); nada de chave real.
 */
export interface FakeDetectionAiState {
  key: AiKeyView['key'];
  tenants: Map<string, { enabled: boolean; monthlyLimitUsd: number; spentUsd: number; responses: number }>;
}

export function createFakeDetectionAi(): FakeDetectionAiState {
  return { key: null, tenants: new Map() };
}

const KEY_PATTERN = /^sk-ant-[A-Za-z0-9_-]{20,250}$/;

function invalid(path: string, message: string): FakeResponse {
  return {
    status: 400,
    body: {
      statusCode: 400,
      message: 'Pedido inválido',
      code: 'invalid_request',
      details: { issues: [{ path, message }] },
    },
  };
}

function view(state: FakeDetectionAiState, tenantId: string, now: Date): TenantAiView {
  const current = state.tenants.get(tenantId) ?? {
    enabled: false,
    monthlyLimitUsd: 20,
    spentUsd: 0,
    responses: 0,
  };
  return {
    enabled: current.enabled,
    monthlyLimitUsd: current.monthlyLimitUsd,
    month: now.toISOString().slice(0, 7),
    spentUsd: current.spentUsd,
    responses: current.responses,
    limitReached: current.enabled && current.spentUsd >= current.monthlyLimitUsd,
    keyConfigured: state.key !== null,
    updatedAt: state.tenants.has(tenantId) ? now.toISOString() : null,
  };
}

/** `GET|PUT|DELETE /v1/admin/ai[/key]`. */
export function handleAiKeyRequest(
  state: FakeDetectionAiState,
  owner: string,
  now: Date,
  method: string,
  second: string | undefined,
  body: unknown,
): FakeResponse | undefined {
  const keyView = (): AiKeyView => ({ model: 'claude-opus-5-5', vaultReady: true, key: state.key });
  if (method === 'GET' && second === undefined) return { status: 200, body: keyView() };
  if (method === 'PUT' && second === 'key') {
    const apiKey = (body as { apiKey?: unknown } | undefined)?.apiKey;
    if (typeof apiKey !== 'string' || !KEY_PATTERN.test(apiKey.trim())) {
      // O nome do campo no erro de validação, não uma chave fixa.
      // nosemgrep: ajinabraham.njsscan.generic.hardcoded_secrets.node_api_key
      return invalid('apiKey', 'não parece uma chave da API da Anthropic');
    }
    state.key = { hint: apiKey.trim().slice(-4), updatedAt: now.toISOString(), updatedBy: `owner:${owner}` };
    return { status: 200, body: keyView() };
  }
  if (method === 'DELETE' && second === 'key') {
    state.key = null;
    return { status: 204, body: undefined };
  }
  return undefined;
}

/** `GET|PUT /v1/admin/tenants/:id/ai`. */
export function handleTenantAiRequest(
  state: FakeDetectionAiState,
  tenantId: string,
  now: Date,
  method: string,
  body: unknown,
): FakeResponse {
  if (method === 'PUT') {
    const input = body as { enabled?: unknown; monthlyLimitUsd?: unknown } | undefined;
    const limit = input?.monthlyLimitUsd;
    if (typeof input?.enabled !== 'boolean') return invalid('enabled', 'informe ligado ou desligado');
    if (typeof limit !== 'number' || limit < 1 || limit > 5000 || Math.round(limit * 100) !== limit * 100) {
      return invalid('monthlyLimitUsd', 'de 1 a 5000, com até dois decimais');
    }
    const previous = state.tenants.get(tenantId);
    state.tenants.set(tenantId, {
      enabled: input.enabled,
      monthlyLimitUsd: limit,
      spentUsd: previous?.spentUsd ?? 0,
      responses: previous?.responses ?? 0,
    });
  }
  return { status: 200, body: view(state, tenantId, now) };
}
