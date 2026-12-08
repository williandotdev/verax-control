import { QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import {
  AWS_SOURCE_GLOBAL_REGION,
  type AwsAccountRegions,
  type AwsOnboarding,
  awsConnectSchema,
  type CloudAccount,
} from '@verax/shared';
import { http, HttpResponse, type RequestHandler } from 'msw';
import { AwsOnboardingSection } from '@/features/admin/aws-onboarding-section';
import { API_URL } from '@/lib/env';
import { createQueryClient } from '@/lib/query-client';
import { readerTemplateHandler } from './aws-reader-template';

/**
 * A API do onboarding da AWS nos testes da tela: o teste diz o estado que a leitura devolve e o que cada escrita
 * responde, e confere os pedidos que chegaram. Nada de regra aqui (a imitação com regras é `mocks/aws-onboarding.ts`):
 * a tela é testada contra respostas exatas, uma por estado. A única coisa que ela faz sozinha é o que o contrato
 * garante em toda resposta do "Conectar": sem resposta própria do teste, a escolha que o pedido levou volta gravada
 * (`connect.capabilities`), porque é por ela que a tela sabe que a escolha foi confirmada.
 */

/** As escritas do onboarding, pelo fim do caminho (as de região: `regions/:region/exclude` e `…/include`). */
export type OnboardingRoute =
  'connect' | 'discovery' | 'authorize' | 'revoke' | 'retry' | 'verify' | 'region_exclude' | 'region_include';

export interface OnboardingCall {
  route: OnboardingRoute;
  /** O ID da fonte, nas rotas de uma fonte; a região, nas rotas de uma região. */
  sourceId: string | null;
  body: unknown;
}

type Reply = AwsOnboarding | Response;
type RegionsReply = AwsAccountRegions | Response;

/**
 * A lista de regiões que a aba "Regiões" lê quando o teste não diz outra: as regiões das fontes e as da descoberta,
 * todas lidas, com as fontes de cada uma.
 */
export function regionsOf(account: CloudAccount, onboarding: AwsOnboarding): AwsAccountRegions {
  const names = new Set(onboarding.discovery.regions);
  for (const source of onboarding.sources) {
    if (source.region !== AWS_SOURCE_GLOBAL_REGION) names.add(source.region);
  }
  return {
    cloudAccountId: account.id,
    regions: [...names].sort().map((region) => {
      const inRegion = onboarding.sources.filter((source) => source.region === region);
      return {
        region,
        read: true,
        excludedAt: null,
        sources: inRegion.length,
        readSources: inRegion.filter(
          (source) => source.authorization.authorizedAt !== null && source.authorization.revokedAt === null,
        ).length,
      };
    }),
  };
}

export interface OnboardingApi {
  handlers: RequestHandler[];
  calls: OnboardingCall[];
  /** Quantas vezes o estado foi lido. */
  reads: () => number;
  /** O que a leitura (e a escrita sem resposta própria) devolve a partir de agora. */
  set: (onboarding: AwsOnboarding) => void;
  /** A resposta de uma escrita: o estado novo (que passa a ser o da leitura) ou uma recusa. */
  on: (route: OnboardingRoute, reply: (call: OnboardingCall) => Reply | Promise<Reply>) => void;
  /**
   * O que a lista de regiões devolve a partir de agora (a leitura e as escritas de região sem resposta própria); sem
   * isso, `regionsOf` do estado de agora. Uma recusa (por ex. 404, o nó de antes da aba) vale para a leitura.
   */
  setRegions: (regions: RegionsReply) => void;
  /** A resposta de uma escrita de região: a lista nova (que passa a ser a da leitura) ou uma recusa. */
  onRegion: (
    route: 'region_exclude' | 'region_include',
    reply: (call: OnboardingCall) => RegionsReply | Promise<RegionsReply>,
  ) => void;
}

/** Uma recusa da API, com o status e o código. */
export function refusal(status: number, code?: string, message = 'mensagem da API'): Response {
  return HttpResponse.json({ statusCode: status, message, ...(code ? { code } : {}) }, { status });
}

function routeOf(pathname: string): { route: OnboardingRoute; sourceId: string | null } | null {
  const rest = pathname.split('/aws/')[1] ?? '';
  if (rest === 'connect' || rest === 'discovery' || rest === 'verify') return { route: rest, sourceId: null };
  if (rest === 'sources/authorize') return { route: 'authorize', sourceId: null };
  const [prefix, sourceId, action] = rest.split('/');
  if (prefix === 'sources' && sourceId && (action === 'revoke' || action === 'retry')) {
    return { route: action, sourceId };
  }
  if (prefix === 'regions' && sourceId && (action === 'exclude' || action === 'include')) {
    return { route: action === 'exclude' ? 'region_exclude' : 'region_include', sourceId };
  }
  return null;
}

export function onboardingApi(account: CloudAccount, initial: AwsOnboarding): OnboardingApi {
  let current = initial;
  let reads = 0;
  const calls: OnboardingCall[] = [];
  const replies = new Map<OnboardingRoute, (call: OnboardingCall) => Reply | Promise<Reply>>();
  let regions: RegionsReply | null = null;
  const regionReplies = new Map<
    OnboardingRoute,
    (call: OnboardingCall) => RegionsReply | Promise<RegionsReply>
  >();
  const base = `${API_URL}/v1/cloud-accounts/${account.id}/aws`;
  const handlers = [
    readerTemplateHandler(),
    http.get(`${base}/onboarding`, () => {
      reads += 1;
      return HttpResponse.json(current);
    }),
    http.get(`${base}/regions`, () =>
      regions instanceof Response
        ? regions.clone()
        : HttpResponse.json(regions ?? regionsOf(account, current)),
    ),
    http.post(`${base}/*`, async ({ request }) => {
      const matched = routeOf(new URL(request.url).pathname);
      if (matched === null) return HttpResponse.json({ statusCode: 404, message: 'rota' }, { status: 404 });
      const call: OnboardingCall = { ...matched, body: await request.json().catch(() => undefined) };
      calls.push(call);
      if (matched.route === 'region_exclude' || matched.route === 'region_include') {
        const reply = await regionReplies.get(matched.route)?.(call);
        if (reply instanceof Response) return reply;
        if (reply !== undefined) regions = reply;
        return HttpResponse.json(
          regions === null || regions instanceof Response ? regionsOf(account, current) : regions,
        );
      }
      const reply = await replies.get(matched.route)?.(call);
      if (reply instanceof Response) return reply;
      if (reply !== undefined) current = reply;
      else if (matched.route === 'connect') {
        const sent = awsConnectSchema.safeParse(call.body ?? {});
        const capabilities = sent.success ? sent.data.capabilities : undefined;
        if (capabilities !== undefined)
          current = { ...current, connect: { ...current.connect, capabilities } };
      }
      // O "Verificar" responde com a conta; as demais, com o estado do onboarding.
      if (matched.route === 'verify') {
        return HttpResponse.json({ ...account, checkRequestedAt: new Date().toISOString() }, { status: 202 });
      }
      return HttpResponse.json(current);
    }),
  ];
  return {
    handlers,
    calls,
    reads: () => reads,
    set: (onboarding) => {
      current = onboarding;
    },
    on: (route, reply) => {
      replies.set(route, reply);
    },
    setRegions: (reply) => {
      regions = reply;
    },
    onRegion: (route, reply) => {
      regionReplies.set(route, reply);
    },
  };
}

/** A seção da conta AWS sozinha, com o cliente de consultas do painel. */
export function renderAwsSection(account: CloudAccount, canWrite = true) {
  return render(
    <QueryClientProvider client={createQueryClient()}>
      <AwsOnboardingSection account={account} canWrite={canWrite} />
    </QueryClientProvider>,
  );
}
