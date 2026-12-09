import Anthropic from '@anthropic-ai/sdk';

/**
 * O cliente da IA atrás de uma interface pequena, para os testes injetarem um dublê (nenhum teste chama a Anthropic de
 * verdade). Em produção, o SDK oficial, criado a cada conversa com a chave decifrada naquela hora: a chave não fica em
 * memória entre conversas nem passa por nenhum log.
 */
export type AiStreamParams = Parameters<Anthropic['beta']['messages']['stream']>[0];
export type AiStreamEvent = Anthropic.Beta.Messages.BetaRawMessageStreamEvent;
export type AiMessage = Anthropic.Beta.Messages.BetaMessage;

export interface AiStream extends AsyncIterable<AiStreamEvent> {
  finalMessage(): Promise<AiMessage>;
}

export interface AiClient {
  stream(params: AiStreamParams): AiStream;
}

export type AiClientFactory = (apiKey: string) => AiClient;

export const AI_CLIENT_FACTORY = Symbol('AI_CLIENT_FACTORY');

/** O teto de espera de uma resposta inteira (a IA pode pensar antes de responder). */
const AI_TIMEOUT_MS = 180_000;

export const anthropicClientFactory: AiClientFactory = (apiKey) => {
  const client = new Anthropic({ apiKey, maxRetries: 2, timeout: AI_TIMEOUT_MS });
  return {
    stream: (params) => client.beta.messages.stream(params),
  };
};

export { Anthropic };
