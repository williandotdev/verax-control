import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  type IncidentDetail,
  incidentDetailSchema,
  type IncidentExport,
  incidentExportSchema,
} from '@verax/shared';
import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';
import { MemoryRouter } from 'react-router';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { IncidentDetailView } from '@/features/incidents/incident-detail';
import { incidentExportFileName } from '@/features/incidents/incident-export';
import { api } from '@/lib/api';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { demoMe } from '@/mocks/fixtures';
import { DEMO_INCIDENTS } from '@/mocks/findings-fixtures';
import { createHandlers, type MockState } from '@/mocks/handlers';
import { stubObjectUrls } from '@/test/object-url';

const server = setupServer();
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }));
afterEach(() => {
  server.resetHandlers();
  api.resetCsrf();
  vi.restoreAllMocks();
  objectUrls?.restore();
  objectUrls = null;
});
afterAll(() => server.close());

let objectUrls: ReturnType<typeof stubObjectUrls> | null = null;

/** "Chave de acesso usada de fora do Brasil": alertas do CloudTrail e do GuardDuty, comentário, orientação e correção. */
const INCIDENT = DEMO_INCIDENTS.chaveComprometida;
const EXPORT_PATH = `${API_URL}/v1/incidents/:id/export`;
const SLOW = { timeout: 12_000 };
const OLD_NODE = 'A exportação chega com a atualização do servidor deste cliente.';

async function renderDetail(state: MockState = { me: demoMe('analista_cliente') }): Promise<IncidentDetail> {
  state.cases ??= 'off';
  server.use(...createHandlers(state));
  const incident = await api.get(`/v1/incidents/${INCIDENT}`, incidentDetailSchema);
  render(
    <QueryClientProvider client={createQueryClient()}>
      <MemoryRouter>
        <IncidentDetailView incident={incident} canWrite={false} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return incident;
}

/** Segura a resposta da exportação até `release()`: o "Montando…" aparece no meio. Sem resposta, segue para o mock. */
function holdExport() {
  let release = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  server.use(
    http.get(EXPORT_PATH, async () => {
      await gate;
      return undefined;
    }),
  );
  return () => release();
}

const exportSection = () => screen.getByRole('region', { name: 'Exportar' });

/** O que o clique no link de download fez: o nome e o arquivo. */
function watchDownloads() {
  objectUrls = stubObjectUrls();
  const { create } = objectUrls;
  const downloads: { name: string; blob: Blob }[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    const blob = create.mock.calls.at(-1)?.[0];
    if (this.download && blob) downloads.push({ name: this.download, blob });
  });
  return downloads;
}

describe('Incidente: exportar', () => {
  it('fica no fim do detalhe, depois do MITRE, com os dois botões', async () => {
    await renderDetail();
    const headings = screen.getAllByRole('heading', { level: 3 }).map((heading) => heading.textContent);
    expect(headings.slice(-2)).toEqual(['MITRE ATT&CK', 'Exportar']);
    const section = exportSection();
    expect(within(section).getByRole('button', { name: 'Exportar PDF' })).toBeEnabled();
    expect(within(section).getByRole('button', { name: 'Exportar JSON' })).toBeEnabled();
  });

  it('Exportar PDF: mostra "Montando…", imprime o documento do incidente com cada alerta e o nome do arquivo', async () => {
    const user = userEvent.setup();
    const incident = await renderDetail();
    let titleWhilePrinting = '';
    let documentWhilePrinting: HTMLElement | null = null;
    const print = vi.spyOn(window, 'print').mockImplementation(() => {
      titleWhilePrinting = document.title;
      documentWhilePrinting = screen.getByTestId('documento-do-incidente');
    });
    const titleBefore = document.title;
    const release = holdExport();

    await user.click(within(exportSection()).getByRole('button', { name: 'Exportar PDF' }));
    expect(await within(exportSection()).findByRole('button', { name: 'Montando…' })).toBeDisabled();
    expect(within(exportSection()).getByRole('button', { name: 'Exportar JSON' })).toBeDisabled();
    release();

    await waitFor(() => expect(print).toHaveBeenCalledTimes(1), SLOW);
    expect(titleWhilePrinting).toMatch(/^incidente-[a-z0-9-]+-018f2c1e-\d{4}-\d{2}-\d{2}$/);
    const printed = documentWhilePrinting as HTMLElement | null;
    if (!printed) throw new Error('o documento não estava na página durante a impressão');
    // Fora do painel (portal no body) e escondido do leitor de tela: só a impressão o mostra.
    expect(printed.parentElement).toBe(document.body);
    expect(printed).toHaveAttribute('aria-hidden', 'true');

    const doc = within(printed);
    expect(doc.getByText('Relatório do incidente')).toBeInTheDocument();
    // As seções da tela, na mesma ordem, numeradas, e no fim os alertas detalhados.
    const sections = doc
      .getAllByRole('heading', { level: 2, hidden: true })
      .map((heading) => heading.textContent);
    expect(sections).toEqual([
      '01Resumo',
      '02Orientação da Verax',
      '03Tratamento',
      '04Histórico',
      '05Correções',
      `06Linha do tempo (${incident.findingCount} alertas)`,
      '07Ativos envolvidos',
      '08MITRE ATT&CK',
      '09Alertas detalhados',
    ]);
    // Cada alerta da linha do tempo, detalhado: regra, ator, IP e o comentário.
    const alerts = printed.querySelectorAll('article[data-alert]');
    expect([...alerts].map((alert) => alert.getAttribute('data-alert'))).toEqual(
      incident.findings.map((finding) => finding.id),
    );
    const stopLogging = [...alerts].find((alert) => alert.textContent?.includes('StopLogging'));
    if (!stopLogging) throw new Error('o alerta do StopLogging não está no documento');
    const alert = within(stopLogging as HTMLElement);
    expect(alert.getByText('80255 (nível 12)')).toBeInTheDocument();
    expect(alert.getByText('deploy-bot (IAMUser)')).toBeInTheDocument();
    expect(alert.getByText('O que aconteceu')).toBeInTheDocument();
    expect(alert.getByText(/O deploy-bot não tem motivo para mexer na trilha/)).toBeInTheDocument();
    expect(alert.getByText('Evento do alerta: no arquivo JSON da exportação.')).toBeInTheDocument();
    // A correção ligada ao incidente, e nada do evento bruto no PDF.
    expect(doc.getByText('Trocar a chave de acesso exposta')).toBeInTheDocument();
    expect(printed.textContent).not.toContain('recipientAccountId');
    expect(printed.textContent).not.toContain('schemaVersion');

    // Fechou a impressão: o documento sai e o título volta.
    window.dispatchEvent(new Event('afterprint'));
    await waitFor(() => expect(screen.queryByTestId('documento-do-incidente')).not.toBeInTheDocument());
    expect(document.title).toBe(titleBefore);
    expect(within(exportSection()).getByRole('button', { name: 'Exportar PDF' })).toBeEnabled();
  });

  it('Exportar JSON: baixa o documento inteiro, com o evento de cada alerta, sem imprimir', async () => {
    const user = userEvent.setup();
    const incident = await renderDetail();
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    const downloads = watchDownloads();
    const release = holdExport();

    await user.click(within(exportSection()).getByRole('button', { name: 'Exportar JSON' }));
    expect(await within(exportSection()).findByRole('button', { name: 'Montando…' })).toBeDisabled();
    expect(within(exportSection()).getByRole('button', { name: 'Exportar PDF' })).toBeDisabled();
    release();

    await waitFor(() => expect(downloads).toHaveLength(1), SLOW);
    const [download] = downloads;
    expect(download?.name).toMatch(/^incidente-[a-z0-9-]+-018f2c1e-\d{4}-\d{2}-\d{2}\.json$/);
    expect(download?.blob.type).toBe('application/json');
    const exported: IncidentExport = incidentExportSchema.parse(
      JSON.parse((await download?.blob.text()) ?? ''),
    );
    expect(exported.incident.id).toBe(INCIDENT);
    expect(exported.findings.map((item) => item.detail.id)).toEqual(
      incident.findings.map((finding) => finding.id),
    );
    expect(exported.findings.some((item) => item.detail.rawEvent?.['recipientAccountId'] !== undefined)).toBe(
      true,
    );
    expect(exported.remediations.items.map((action) => action.title)).toContain(
      'Trocar a chave de acesso exposta',
    );
    expect(exported.history.items.length).toBeGreaterThan(0);
    expect(objectUrls?.revoke).toHaveBeenCalledWith('blob:verax-teste');
    expect(print).not.toHaveBeenCalled();
    expect(screen.queryByTestId('documento-do-incidente')).not.toBeInTheDocument();
    expect(within(exportSection()).getByRole('button', { name: 'Exportar JSON' })).toBeEnabled();
  });

  it('a falha da exportação aparece na seção, sem imprimir nem baixar', async () => {
    const user = userEvent.setup();
    await renderDetail();
    const print = vi.spyOn(window, 'print').mockImplementation(() => {});
    const downloads = watchDownloads();
    server.use(
      http.get(EXPORT_PATH, () =>
        HttpResponse.json({ statusCode: 503, message: 'Serviço indisponível' }, { status: 503 }),
      ),
    );

    await user.click(within(exportSection()).getByRole('button', { name: 'Exportar PDF' }));
    const alert = await within(exportSection()).findByRole('alert', {}, SLOW);
    expect(alert).not.toHaveTextContent(OLD_NODE);
    expect(alert.textContent).not.toBe('');
    expect(print).not.toHaveBeenCalled();
    expect(downloads).toHaveLength(0);
    expect(within(exportSection()).getByRole('button', { name: 'Exportar PDF' })).toBeEnabled();
  });

  it('num servidor de antes (sem a rota), avisa que a exportação chega com a atualização', async () => {
    const user = userEvent.setup();
    await renderDetail();
    const downloads = watchDownloads();
    server.use(
      http.get(EXPORT_PATH, () =>
        HttpResponse.json({ statusCode: 404, message: 'Cannot GET' }, { status: 404 }),
      ),
    );

    await user.click(within(exportSection()).getByRole('button', { name: 'Exportar JSON' }));
    expect(await within(exportSection()).findByRole('alert', {}, SLOW)).toHaveTextContent(OLD_NODE);
    expect(downloads).toHaveLength(0);
  });
});

describe('incidentExportFileName', () => {
  it('o título só com letras, números e hífen, o começo do ID e o dia em Brasília', async () => {
    server.use(...createHandlers({ me: demoMe('analista_cliente'), cases: 'off' }));
    const exported = await api.get(`/v1/incidents/${INCIDENT}/export`, incidentExportSchema);
    // 02:30 UTC do dia 18 ainda é dia 17 em Brasília.
    const name = incidentExportFileName({ ...exported, generatedAt: '2026-12-18T02:30:00.000Z' });
    expect(name).toMatch(/^incidente-[a-z0-9-]+-018f2c1e-2026-12-17$/);
    expect(name).not.toMatch(/--|[^a-z0-9-]/);
  });
});
