/**
 * Evento do alerta no indexer do Wazuh (T5.4), só para o achado gravado antes do `Finding.alertEvent` (04/12/2026): desde
 * então, o detalhe mostra o evento enxuto e mascarado guardado com o achado (`alerts/alert-event.ts`) e não consulta o
 * indexer. O achado antigo guarda só `(source, rawEventId)` para buscá-lo, com o ID do alerta da primeira leitura,
 * enquanto o índice o tem (7 dias). Sem indexer configurado, o detalhe sai sem o evento.
 */
export const RAW_EVENT_READER = Symbol('RAW_EVENT_READER');

export interface RawEventReader {
  /** O evento já saneado (sem `full_log`, `previous_output` nem cabeçalhos de credencial), ou null. */
  read(source: string, rawEventId: string): Promise<Record<string, unknown> | null>;
}

/** Ambiente sem Wazuh (desenvolvimento e testes): o detalhe mostra que o evento não está disponível. */
export class NoRawEvents implements RawEventReader {
  read(): Promise<Record<string, unknown> | null> {
    return Promise.resolve(null);
  }
}
