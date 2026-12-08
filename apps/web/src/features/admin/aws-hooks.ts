import { AWS_SOURCE_RETRY_INTERVAL_MS, type AwsOnboardingErrorCode, type CloudAccount } from '@verax/shared';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  type AwsAuthorizationChoice,
  type AwsStackOptions,
  type PrefilledTemplate,
  prefilledReaderTemplate,
} from '@/features/admin/aws-connect';
import { useAwsReaderTemplate, useAwsRegions, useAwsRetrySource } from '@/features/admin/aws-onboarding-api';
import { type AwsExcludedRegions, NO_EXCLUDED_REGIONS } from '@/features/admin/aws-sources';
import { ApiRequestError } from '@/lib/api-client';

/**
 * O horário de agora (em milissegundos), atualizado de tempos em tempos: para o que a tela mostra em relação ao relógio
 * (o tempo que falta da janela do "Conectar"). O estado da conta continua vindo só da API; isto só redesenha a conta
 * regressiva.
 */
export function useNow(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/** O arquivo da pilha desta conta: carregando, com erro de leitura do modelo, ou montado (ou recusado, com o motivo). */
export interface AwsStackFile {
  loading: boolean;
  error: boolean;
  retry: () => void;
  file: PrefilledTemplate | null;
  /** O arquivo com outra escolha (a que a API acabou de confirmar); null enquanto o modelo não foi lido. */
  build: (choice: AwsAuthorizationChoice) => PrefilledTemplate | null;
}

/**
 * O arquivo preenchido desta conta com a escolha informada, pronto antes do clique: o modelo é lido quando a tela abre,
 * e o preenchimento roda no navegador. Assim o arquivo sai na hora em que a escolha é confirmada, sem outra ida à rede.
 */
export function useAwsStackFile(
  account: CloudAccount,
  choice: AwsAuthorizationChoice,
  enabled = true,
  options: AwsStackOptions = {},
): AwsStackFile {
  const template = useAwsReaderTemplate(enabled);
  const text = template.data;
  const albLogs = options.albLogs === true;
  const build = useCallback(
    (chosen: AwsAuthorizationChoice) =>
      text === undefined ? null : prefilledReaderTemplate(text, account, chosen, { albLogs }),
    [text, account, albLogs],
  );
  const file = useMemo(() => build(choice), [build, choice]);
  return {
    loading: enabled && template.isPending,
    error: template.isError,
    retry: () => void template.refetch(),
    file,
    build,
  };
}

/** O "Verificar de novo" (ou "Tentar de novo") das fontes de uma conta. */
export interface SourceRetry {
  /**
   * Este ambiente confere uma fonte a pedido? Onde o servidor não descobre as fontes sozinho (`discoveryAvailable` da
   * API), o pedido seria recusado: o botão nem aparece.
   */
  available: boolean;
  /** Pede à API a conferência da fonte. */
  retry: (sourceId: string) => void;
  /** A fonte cujo pedido está indo para a API agora; null sem pedido no caminho. */
  pendingId: string | null;
  /** Quantos segundos faltam para a mesma fonte aceitar outro pedido; 0 quando já aceita. */
  secondsLeft: (sourceId: string) => number;
  /** A recusa do último pedido e a fonte dele; null sem recusa. */
  error: { sourceId: string; error: unknown } | null;
}

const RETRY_RATE_LIMITED: AwsOnboardingErrorCode = 'SOURCE_RETRY_RATE_LIMITED';

/**
 * O pedido de conferência de uma fonte, um para a conta inteira (a fonte muda de lista quando a resposta chega). A API
 * aceita um pedido a cada 30 s por fonte (`AWS_SOURCE_RETRY_INTERVAL_MS`; o seguinte responde 429
 * `SOURCE_RETRY_RATE_LIMITED`): depois do clique, o botão da fonte fica desligado pelos segundos que faltam, contados
 * aqui, para o clique seguinte não bater na recusa. A contagem só anda enquanto alguma fonte está esperando. Uma
 * recusa por outro motivo (a conta desconectada, por exemplo) desfaz a espera: a API não gravou pedido nenhum, e o
 * botão volta a valer assim que o motivo for resolvido.
 */
export function useSourceRetry(accountId: string, available = true): SourceRetry {
  const mutation = useAwsRetrySource(accountId);
  const [until, setUntil] = useState<ReadonlyMap<string, number>>(() => new Map());
  const [now, setNow] = useState(() => Date.now());
  const waiting = [...until.values()].some((at) => at > now);
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, [waiting]);

  const retry = (sourceId: string) => {
    const clickedAt = Date.now();
    setNow(clickedAt);
    setUntil((current) => new Map(current).set(sourceId, clickedAt + AWS_SOURCE_RETRY_INTERVAL_MS));
    mutation.mutate(sourceId, {
      onError: (error) => {
        if (error instanceof ApiRequestError && error.code === RETRY_RATE_LIMITED) return;
        setUntil((current) => {
          const next = new Map(current);
          next.delete(sourceId);
          return next;
        });
      },
    });
  };
  const failed = mutation.variables;
  return {
    available,
    retry,
    pendingId: mutation.isPending ? (mutation.variables ?? null) : null,
    secondsLeft: (sourceId) => Math.max(0, Math.ceil(((until.get(sourceId) ?? 0) - now) / 1_000)),
    error: mutation.error && failed !== undefined ? { sourceId: failed, error: mutation.error } : null,
  };
}

/**
 * As regiões fora da leitura da conta (a aba "Regiões"), para as listas de fontes dizerem o motivo e não oferecerem o
 * "Ler" de uma fonte delas. Vazia enquanto a lista não chegou e no nó de antes da aba: a API recusa do mesmo jeito.
 */
export function useAwsExcludedRegions(accountId: string): AwsExcludedRegions {
  const { data } = useAwsRegions(accountId);
  return useMemo(
    () =>
      data == null
        ? NO_EXCLUDED_REGIONS
        : new Set(data.regions.filter((region) => !region.read).map((region) => region.region)),
    [data],
  );
}
