import type { IncidentDetail, IncidentExport } from '@verax/shared';
import { useMutation } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { loadDocumentFonts } from '@/features/executive-report/fonts';
import { IncidentExportDocument } from '@/features/incidents/incident-export-document';
import {
  downloadIncidentJson,
  exportMissing,
  fetchIncidentExport,
  incidentExportFileName,
} from '@/features/incidents/incident-export';
import { errorMessage } from '@/lib/errors';

type ExportKind = 'pdf' | 'json';

/**
 * "Exportar", no fim do detalhe do incidente (17/12/2026): tudo o que o painel sabe do incidente, num PDF para ler e num
 * JSON com o evento de cada alerta. Uma chamada só (`GET /v1/incidents/:id/export`) monta o documento; nada fica gravado
 * no servidor, e o arquivo sai do navegador.
 *
 * O PDF é a impressão do navegador ("Salvar como PDF"), como o relatório executivo: o documento entra num portal no `body`
 * só durante a impressão, e o `@media print` (`incident-export.css`) imprime só ele. Sem biblioteca de PDF (a CSP do
 * painel não deixa `eval` nem WebAssembly), o texto sai selecionável e a quebra de página fica com o navegador.
 */
export function IncidentExportSection({ incident }: { incident: IncidentDetail }) {
  const [printing, setPrinting] = useState<IncidentExport | null>(null);
  const exporting = useMutation({
    mutationFn: (_kind: ExportKind) => fetchIncidentExport(incident.id),
    onSuccess: (exported, kind) => {
      if (kind === 'json') downloadIncidentJson(exported);
      else setPrinting(exported);
    },
  });

  // A fonte mono do documento carrega antes do clique, para a impressão não sair na do sistema.
  useEffect(() => loadDocumentFonts(), []);

  useEffect(() => {
    if (printing === null) return;
    // O nome sugerido do PDF é o título da página: troca durante a impressão e volta quando ela fecha.
    const previous = document.title;
    document.title = incidentExportFileName(printing);
    const done = () => setPrinting(null);
    window.addEventListener('afterprint', done, { once: true });
    window.print();
    return () => {
      window.removeEventListener('afterprint', done);
      document.title = previous;
    };
  }, [printing]);

  const pending = exporting.isPending ? exporting.variables : null;
  const error = exporting.error;

  return (
    <section aria-labelledby="incidente-exportar" className="space-y-2">
      <h3 id="incidente-exportar" className="text-sm font-semibold">
        Exportar
      </h3>
      <p className="text-xs text-muted-foreground">
        Tudo sobre o incidente, com cada alerta detalhado. O PDF abre na impressão do navegador: escolha
        “Salvar como PDF”. O JSON traz também o evento de cada alerta.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="secondary"
          size="sm"
          className="max-sm:min-h-11"
          disabled={exporting.isPending}
          onClick={() => exporting.mutate('pdf')}
        >
          {pending === 'pdf' ? 'Montando…' : 'Exportar PDF'}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          className="max-sm:min-h-11"
          disabled={exporting.isPending}
          onClick={() => exporting.mutate('json')}
        >
          {pending === 'json' ? 'Montando…' : 'Exportar JSON'}
        </Button>
      </div>
      {error && (
        <p role="alert" className="text-sm text-critical-text">
          {exportMissing(error)
            ? 'A exportação chega com a atualização do servidor deste cliente.'
            : errorMessage(error)}
        </p>
      )}
      {printing && <IncidentExportDocument exported={printing} />}
    </section>
  );
}
