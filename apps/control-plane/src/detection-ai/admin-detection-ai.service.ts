import { HttpStatus, Inject, Injectable } from '@nestjs/common';
import { AI_API_KEY_PATTERN } from '@verax/vault-envelope';
import { InjectPinoLogger, PinoLogger } from 'nestjs-pino';
import { z } from 'zod';
import { ADMIN_TENANT_LIMITS, type AdminTenantLimits } from '../admin/admin-tenants.service.js';
import { invalidRequest } from '../admin/validation.js';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../common/clock.js';
import { APP_CONFIG, type AppConfig } from '../common/config/config.module.js';
import { ApiError } from '../common/http/api-error.js';
import { forgetLiveSecret, registerLiveSecret } from '../common/logger/sanitize.js';
import { isUlid } from '../common/ulid.js';
import { COLLECTIONS } from '../firestore/collections.js';
import { DOCUMENT_STORE, type DocumentStore, parseDocument } from '../firestore/document-store.js';
import type { OwnerContext } from '../pricing/pricing-store.js';
import { TenantStore } from '../tenants/tenant-store.js';
import { aiVaultPublicKey, sealAiKey } from './ai-key-vault.js';
import { AI_MODEL } from './ai-pricing.js';
import { readNodeAiSettings, readNodeAiUsage } from './ai-session.js';
import {
  AI_KEY_DOC,
  AI_KEY_HINT_LENGTH,
  type AiKeyDoc,
  aiKeyDocSchema,
  limitReached,
  monthlyLimitSchema,
  NANO_PER_USD,
  NODE_AI_SETTINGS_DOC,
  nodeAiSettingsSchema,
  usageMonth,
} from './detection-ai.schema.js';

/** O padrão de um cliente que nunca foi ligado: desligada, com um limite pequeno sugerido. */
export const DEFAULT_MONTHLY_LIMIT_USD = 20;

export interface AiKeyView {
  model: string;
  /** O cp-admin tem a chave pública do cofre (sem ela, cadastrar responde 503). */
  vaultReady: boolean;
  key: { hint: string; updatedAt: string; updatedBy: string } | null;
}

export interface TenantAiView {
  enabled: boolean;
  monthlyLimitUsd: number;
  month: string;
  spentUsd: number;
  responses: number;
  limitReached: boolean;
  keyConfigured: boolean;
  updatedAt: string | null;
}

const keyBodySchema = z.strictObject({
  apiKey: z.string().trim().regex(AI_API_KEY_PATTERN, { error: 'não parece uma chave da API da Anthropic' }),
});

const tenantBodySchema = z.strictObject({
  enabled: z.boolean(),
  monthlyLimitUsd: monthlyLimitSchema,
});

/**
 * O console do responsável na conversa com a IA: cadastrar ou remover a chave da API (cifrada aqui com a chave pública
 * do cofre da IA; o cp-admin nunca a lê de volta, e a tela só vê os últimos 4 caracteres) e, por cliente, ligar a IA e
 * definir o limite de gasto do mês. Toda mudança vai à auditoria, nunca com a chave.
 */
@Injectable()
export class AdminDetectionAiService {
  constructor(
    @Inject(DOCUMENT_STORE) private readonly store: DocumentStore,
    private readonly tenants: TenantStore,
    private readonly audit: AuditService,
    @Inject(ADMIN_TENANT_LIMITS) private readonly limits: AdminTenantLimits,
    @Inject(CLOCK) private readonly clock: Clock,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    @InjectPinoLogger(AdminDetectionAiService.name) private readonly logger: PinoLogger,
  ) {}

  async keyView(): Promise<AiKeyView> {
    const key = await this.readKey();
    return {
      model: AI_MODEL,
      vaultReady: aiVaultPublicKey(this.config.AI_KEY_VAULT_PUBLIC_KEY) !== undefined,
      key:
        key === undefined
          ? null
          : { hint: key.hint, updatedAt: key.updatedAt.toISOString(), updatedBy: key.updatedBy },
    };
  }

  async setKey(body: unknown, owner: OwnerContext): Promise<AiKeyView> {
    const raw = (body as { apiKey?: unknown } | null)?.apiKey;
    if (typeof raw === 'string') registerLiveSecret(raw.trim());
    try {
      const parsed = keyBodySchema.safeParse(body ?? {});
      if (!parsed.success) throw invalidRequest(parsed.error);
      const apiKey = parsed.data.apiKey;
      const publicKey = aiVaultPublicKey(this.config.AI_KEY_VAULT_PUBLIC_KEY);
      if (publicKey === undefined) {
        throw new ApiError(
          HttpStatus.SERVICE_UNAVAILABLE,
          'O cofre da IA não está configurado no plano de controle.',
          'ai_vault_unconfigured',
        );
      }
      this.take(owner);
      const now = this.clock.now();
      const actor = `owner:${owner.email}`;
      const doc: AiKeyDoc = aiKeyDocSchema.parse({
        envelope: sealAiKey(publicKey, apiKey),
        hint: apiKey.slice(-AI_KEY_HINT_LENGTH),
        updatedAt: now,
        updatedBy: actor,
      });
      await this.store.runTransaction(async (tx) => {
        const previous = await tx.get(COLLECTIONS.aiSettings, AI_KEY_DOC);
        tx.set(COLLECTIONS.aiSettings, AI_KEY_DOC, doc);
        this.audit.record(tx, {
          actor,
          action: previous === undefined ? 'ai.key_set' : 'ai.key_replaced',
          // Só o final da chave, como a tela mostra: nunca a chave nem o envelope.
          details: { hint: doc.hint, model: AI_MODEL },
          requestId: owner.requestId,
        });
      });
      this.logger.info({ event: 'admin_ai_key_set' }, 'chave da IA cadastrada');
      return await this.keyView();
    } finally {
      if (typeof raw === 'string') forgetLiveSecret(raw.trim());
    }
  }

  async removeKey(owner: OwnerContext): Promise<void> {
    this.take(owner);
    const actor = `owner:${owner.email}`;
    await this.store.runTransaction(async (tx) => {
      const previous = await tx.get(COLLECTIONS.aiSettings, AI_KEY_DOC);
      if (previous === undefined) return;
      const hint = aiKeyDocSchema.safeParse(previous).data?.hint ?? null;
      tx.delete(COLLECTIONS.aiSettings, AI_KEY_DOC);
      this.audit.record(tx, {
        actor,
        action: 'ai.key_removed',
        details: { hint },
        requestId: owner.requestId,
      });
    });
  }

  async tenantView(tenantId: string): Promise<TenantAiView> {
    await this.tenant(tenantId);
    return this.view(tenantId);
  }

  async setTenant(tenantId: string, body: unknown, owner: OwnerContext): Promise<TenantAiView> {
    const parsed = tenantBodySchema.safeParse(body ?? {});
    if (!parsed.success) throw invalidRequest(parsed.error);
    const tenant = await this.tenant(tenantId);
    this.take(owner);
    const actor = `owner:${owner.email}`;
    await this.store.runTransaction(async (tx) => {
      const before = await readNodeAiSettings(tx, tenant.id);
      const now = this.clock.now();
      tx.set(
        COLLECTIONS.nodeAi(tenant.id),
        NODE_AI_SETTINGS_DOC,
        nodeAiSettingsSchema.parse({ ...parsed.data, updatedAt: now, updatedBy: actor }),
      );
      this.audit.record(tx, {
        actor,
        action: 'tenant.console_request',
        tenantId: tenant.id,
        details: {
          operation: 'detection_ai_settings',
          outcome: 'ok',
          enabled: parsed.data.enabled,
          monthlyLimitUsd: parsed.data.monthlyLimitUsd,
          previousEnabled: before?.enabled ?? false,
          previousMonthlyLimitUsd: before?.monthlyLimitUsd ?? null,
        },
        requestId: owner.requestId,
      });
    });
    return this.view(tenant.id);
  }

  private async view(tenantId: string): Promise<TenantAiView> {
    const now = this.clock.now();
    const month = usageMonth(now);
    const settings = await readNodeAiSettings(this.store, tenantId);
    const usage = await readNodeAiUsage(this.store, tenantId, month);
    const key = await this.readKey();
    const monthlyLimitUsd = settings?.monthlyLimitUsd ?? DEFAULT_MONTHLY_LIMIT_USD;
    return {
      enabled: settings?.enabled ?? false,
      monthlyLimitUsd,
      month,
      spentUsd: Math.round(((usage?.costNanoUsd ?? 0) / NANO_PER_USD) * 10_000) / 10_000,
      responses: usage?.responses ?? 0,
      limitReached: settings === undefined ? false : limitReached(usage, { ...settings, monthlyLimitUsd }),
      keyConfigured: key !== undefined,
      updatedAt: settings?.updatedAt.toISOString() ?? null,
    };
  }

  private async readKey(): Promise<AiKeyDoc | undefined> {
    const data = await this.store.get(COLLECTIONS.aiSettings, AI_KEY_DOC);
    return data === undefined
      ? undefined
      : parseDocument(aiKeyDocSchema, COLLECTIONS.aiSettings, AI_KEY_DOC, data);
  }

  private async tenant(tenantId: string) {
    const tenant = isUlid(tenantId) ? await this.tenants.get(tenantId) : undefined;
    if (tenant === undefined) {
      throw new ApiError(HttpStatus.NOT_FOUND, 'Cliente não encontrado.', 'tenant_not_found');
    }
    return tenant;
  }

  private take(owner: OwnerContext): void {
    if (!this.limits.operations.take(owner.email).allowed) {
      throw new ApiError(
        HttpStatus.TOO_MANY_REQUESTS,
        'Muitas tentativas. Tente novamente mais tarde.',
        'rate_limited',
      );
    }
  }
}
