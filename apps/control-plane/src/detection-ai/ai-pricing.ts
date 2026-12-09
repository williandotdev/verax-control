/**
 * O preço da IA por modelo, em dólares por milhão de tokens (a tabela pública da Anthropic). O custo de cada resposta é
 * contado por tentativa (`usage.iterations`): com o fallback do servidor ligado, uma resposta pode ter passado por mais
 * de um modelo, e cada tentativa é cobrada pelo preço do modelo dela. A escrita no cache é a de 5 minutos (1,25 vez a
 * entrada), a única que a conversa usa.
 *
 * Um modelo fora da tabela é cobrado pelo maior preço dela: o limite do cliente nunca fica por baixo.
 */
export interface ModelPrice {
  /** Entrada, saída, leitura do cache e escrita no cache, em US$ por milhão de tokens. */
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number;
  readonly cacheWrite: number;
}

export const AI_MODEL = 'claude-opus-5-5';

export const MODEL_PRICES: Readonly<Record<string, ModelPrice>> = {
  'claude-opus-5-5': { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 },
  // Os modelos do fallback padrão do Opus 5.5.
  'claude-opus-5': { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
  'claude-opus-4-8': { input: 5, output: 25, cacheRead: 0.5, cacheWrite: 6.25 },
};

const HIGHEST: ModelPrice = Object.values(MODEL_PRICES).reduce((max, price) => ({
  input: Math.max(max.input, price.input),
  output: Math.max(max.output, price.output),
  cacheRead: Math.max(max.cacheRead, price.cacheRead),
  cacheWrite: Math.max(max.cacheWrite, price.cacheWrite),
}));

export function priceOf(model: string | null | undefined): ModelPrice {
  if (model === null || model === undefined) return HIGHEST;
  // O id pode vir com sufixo de data (`claude-opus-5-20260101`): vale o prefixo da tabela.
  const key = Object.keys(MODEL_PRICES).find((name) => model === name || model.startsWith(`${name}-2`));
  return key === undefined ? HIGHEST : (MODEL_PRICES[key] ?? HIGHEST);
}

export interface AttemptUsage {
  model: string | null;
  input_tokens: number;
  output_tokens: number;
  cache_read_input_tokens: number | null;
  cache_creation_input_tokens: number | null;
}

export interface UsageTotals {
  costNanoUsd: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

/**
 * tokens × (US$ por milhão) = microdólares; × 1000 = nanodólares. Os preços têm no máximo duas casas decimais, então
 * `preço × 1000` é inteiro e a conta fica exata.
 */
function nano(tokens: number, pricePerMillion: number): number {
  return tokens * Math.round(pricePerMillion * 1000);
}

export function costOf(attempts: readonly AttemptUsage[]): UsageTotals {
  const totals: UsageTotals = {
    costNanoUsd: 0,
    inputTokens: 0,
    outputTokens: 0,
    cacheReadTokens: 0,
    cacheWriteTokens: 0,
  };
  for (const attempt of attempts) {
    const price = priceOf(attempt.model);
    const cacheRead = attempt.cache_read_input_tokens ?? 0;
    const cacheWrite = attempt.cache_creation_input_tokens ?? 0;
    totals.inputTokens += attempt.input_tokens;
    totals.outputTokens += attempt.output_tokens;
    totals.cacheReadTokens += cacheRead;
    totals.cacheWriteTokens += cacheWrite;
    totals.costNanoUsd +=
      nano(attempt.input_tokens, price.input) +
      nano(attempt.output_tokens, price.output) +
      nano(cacheRead, price.cacheRead) +
      nano(cacheWrite, price.cacheWrite);
  }
  return totals;
}
