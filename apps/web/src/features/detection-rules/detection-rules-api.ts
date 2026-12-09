import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  type DetectionListCreate,
  detectionListEntriesAddResultSchema,
  detectionListEntriesSchema,
  type DetectionListEntriesAdd,
  detectionListListSchema,
  detectionListSchema,
  type DetectionListUpdate,
  type DetectionRuleCreate,
  detectionRuleListSchema,
  detectionRuleSchema,
  type DetectionRuleUpdate,
  detectionTuningListSchema,
  type DetectionTuningScenario,
  detectionTuningStoredSchema,
  type DetectionTuningWafSignal,
  detectionTuningWafSignalSchema,
  type DetectionTuningWrite,
  sharedIntelStatusSchema,
} from '@verax/shared';
import { api } from '@/lib/api';
import { ApiRequestError } from '@/lib/api-client';

/**
 * As regras de detecção por cliente no painel (`/v1/detection-rules` e `/v1/detection-lists`) e os parâmetros dos casos
 * de uso (`/v1/detection-tunings`). Os administradores (do cliente e da Verax) leem e gravam; num servidor de antes, só a
 * Verax grava (o painel sabe pela resposta dos parâmetros: 404 lá). Toda escrita relê as listas: a tela não adianta estado.
 */

export const ENTRIES_PAGE_SIZE = 50;
const RULES = ['detection-rules'] as const;
const LISTS = ['detection-lists'] as const;
const TUNINGS = ['detection-tunings'] as const;
/** A cobertura (`detection-coverage/coverage-api.ts`): as sugestões mudam com as regras e as listas. */
const COVERAGE = ['detection-coverage'] as const;
const entriesKey = (listId: string) => ['detection-list-entries', listId] as const;
const id = (value: string) => encodeURIComponent(value);

export const useDetectionRules = (enabled: boolean) =>
  useQuery({
    queryKey: RULES,
    queryFn: () => api.get('/v1/detection-rules', detectionRuleListSchema),
    enabled,
  });

export const useDetectionLists = (enabled: boolean) =>
  useQuery({
    queryKey: LISTS,
    queryFn: () => api.get('/v1/detection-lists', detectionListListSchema),
    enabled,
  });

/**
 * A proteção compartilhada da Verax (`/v1/shared-intel`): ligada ou não neste nó e quantos indicadores valem. Só leitura;
 * o nó de antes responde 404, e a tela não mostra o quadro.
 */
export const useSharedIntel = (enabled: boolean) =>
  useQuery({
    queryKey: ['shared-intel'],
    queryFn: () => api.get('/v1/shared-intel', sharedIntelStatusSchema),
    enabled,
    retry: false,
  });

/**
 * Os parâmetros dos casos de uso e quem pode mudar (`canWrite`). O servidor de antes responde 404: os casos aparecem sem
 * os parâmetros, e o administrador do cliente sem o "Implementar".
 */
export const useDetectionTunings = (enabled: boolean) =>
  useQuery({
    queryKey: TUNINGS,
    queryFn: () => api.get('/v1/detection-tunings', detectionTuningListSchema),
    enabled,
    retry: false,
  });

/**
 * O sinal do WAF da 990406 (o cabeçalho do visitante e se o log do WAF é lido). `null`: o servidor de antes (404), e o
 * formulário não mostra nem manda o cabeçalho. A chave fica sob a dos parâmetros: gravar relê também esta.
 */
export const useDetectionTuningWafSignal = (scenarioId: DetectionTuningScenario, enabled: boolean) =>
  useQuery({
    queryKey: [...TUNINGS, scenarioId, 'waf-signal'],
    queryFn: async (): Promise<DetectionTuningWafSignal | null> => {
      try {
        return await api.get(
          `/v1/detection-tunings/${id(scenarioId)}/waf-signal`,
          detectionTuningWafSignalSchema,
        );
      } catch (error) {
        if (error instanceof ApiRequestError && error.status === 404) return null;
        throw error;
      }
    },
    enabled,
    retry: false,
  });

export const useWriteDetectionTuning = (scenarioId: DetectionTuningScenario) =>
  useWrite([TUNINGS], (input: DetectionTuningWrite) =>
    api.put(`/v1/detection-tunings/${id(scenarioId)}`, input, detectionTuningStoredSchema),
  );

export const useDetectionListEntries = (listId: string, page: number) =>
  useQuery({
    queryKey: [...entriesKey(listId), page],
    queryFn: () =>
      api.get(
        `/v1/detection-lists/${id(listId)}/entries?page=${page}&pageSize=${ENTRIES_PAGE_SIZE}`,
        detectionListEntriesSchema,
      ),
    placeholderData: keepPreviousData,
  });

function useWrite<TInput, TOutput>(
  keys: readonly (readonly string[])[],
  write: (input: TInput) => Promise<TOutput>,
) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: write,
    onSuccess: () => {
      for (const key of [...keys, COVERAGE]) void queryClient.invalidateQueries({ queryKey: [...key] });
    },
  });
}

export const useCreateDetectionRule = () =>
  useWrite([RULES], (input: DetectionRuleCreate) =>
    api.post('/v1/detection-rules', input, detectionRuleSchema),
  );
export const useUpdateDetectionRule = (ruleId: string) =>
  useWrite([RULES], (input: DetectionRuleUpdate) =>
    api.patch(`/v1/detection-rules/${id(ruleId)}`, input, detectionRuleSchema),
  );
export const useDeleteDetectionRule = (ruleId: string) =>
  useWrite([RULES], () => api.delete(`/v1/detection-rules/${id(ruleId)}`));

export const useCreateDetectionList = () =>
  useWrite([LISTS], (input: DetectionListCreate) =>
    api.post('/v1/detection-lists', input, detectionListSchema),
  );
export const useUpdateDetectionList = (listId: string) =>
  useWrite([LISTS], (input: DetectionListUpdate) =>
    api.patch(`/v1/detection-lists/${id(listId)}`, input, detectionListSchema),
  );
export const useDeleteDetectionList = (listId: string) =>
  useWrite([LISTS], () => api.delete(`/v1/detection-lists/${id(listId)}`));
export const useAddDetectionEntries = (listId: string) =>
  useWrite([LISTS, entriesKey(listId)], (input: DetectionListEntriesAdd) =>
    api.post(`/v1/detection-lists/${id(listId)}/entries`, input, detectionListEntriesAddResultSchema),
  );
export const useDeleteDetectionEntry = (listId: string) =>
  useWrite([LISTS, entriesKey(listId)], (entryId: string) =>
    api.delete(`/v1/detection-lists/${id(listId)}/entries/${id(entryId)}`),
  );
