import { alertEventExcerpt } from '../alerts/alert-event.js';
import type { AlertSearchClient } from '../alerts/alert-sync.js';
import { alertById } from '../indexer/alert-queries.js';
import type { RawEventReader } from './raw-events.js';

/**
 * Evento do alerta do detalhe buscado no indexer do Wazuh pelo id do alerta, só para o achado gravado antes do
 * `Finding.alertEvent` (e que o preenchimento, `alerts/alert-event-backfill.ts`, ainda não alcançou). Sai no mesmo formato
 * do evento guardado com o achado (`alertEventExcerpt`: enxuto e mascarado, sem `full_log`, sem `previous_output` e sem
 * valor de segredo): o detalhe nunca mostra mais do que a Verax guardaria. Fora da retenção, não há evento.
 */
export class IndexerRawEvents implements RawEventReader {
  constructor(private readonly indexer: AlertSearchClient) {}

  async read(source: string, rawEventId: string): Promise<Record<string, unknown> | null> {
    if (source !== 'wazuh') return null;
    const [hit] = await this.indexer.search(alertById(rawEventId));
    if (!hit) return null;
    return alertEventExcerpt(hit.source);
  }
}
