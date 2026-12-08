# Casos de uso: parâmetros ajustáveis e "Implementar" no lugar do "Pedir à Verax" ⚠️ altera o banco (migration) (08/12/2026)

- **Por quê:** pedido do responsável. Os casos de uso precisam do "multiplicador" para configurar a regra: no caso
  "falhas de login seguidas de sucesso", depois de quantas falhas, em quanto tempo e se as falhas são do mesmo endereço,
  com cuidado para não somar contas e endereços diferentes (seria uso normal). Nas sugestões, sai o texto do "Pedir à
  Verax" e o botão passa a ser **Implementar**, que já define os parâmetros e as regras, tudo editável depois.
- **O que mudou:**
  - **Parâmetros do caso de uso SC-0002 (força bruta e adivinhação de senha)**, com limites e padrão em
    `packages/shared/src/detection-tuning.ts`. Eles valem no motor do ALB (`apps/api/src/weblogs/rules.ts`):
    - **990406, falhas de login seguidas de sucesso:**
      - falhas antes do sucesso: padrão 10, de 3 a 200;
      - janela: padrão 60 min, de 5 a 60, de 5 em 5;
      - sempre o mesmo endereço e a mesma rota: falhas de endereços diferentes não se somam;
      - crítica com 5× as falhas.
    - **990405, força bruta por um mesmo endereço:**
      - falhas: padrão 20, de 3 a 1000;
      - janela: padrão 15 min, de 5 a 60, de 5 em 5;
      - alta com 5×.
    - **990407, força bruta distribuída** (janela fixa de 15 min):
      - falhas somadas: padrão 500, de 50 a 100000;
      - endereços diferentes: padrão 30, de 5 a 1000;
      - o teto por endereço segue as falhas da 990405.
  - **Ao lado de cada parâmetro**, a frase do efeito (por exemplo, "Dispara quando o mesmo endereço erra o login 10 vezes
    na mesma rota em até 60 min e depois entra..."). Também ficam as notas do que não é parâmetro:
    - o log do ALB não traz a conta;
    - o endereço compartilhado (NAT) precisa de 5× as falhas;
    - os multiplicadores do balanceador e da rota multiplicam os números.
  - **Contrato novo:**
    - `GET /v1/detection-tunings`: o que vale, o padrão, o ajuste gravado, se a fonte está ligada e se a sessão grava;
    - `PUT /v1/detection-tunings/:scenarioId`: valores e ligado ou desligado;
    - tabela `DetectionTuning`, uma linha por cliente e caso de uso;
    - o worker lê o ajuste ligado a cada passagem (`loadSourceConfig`): desligado ou fora do formato, vale o padrão.
  - **Quem grava:** o administrador do cliente e a equipe da Verax.
    - Isso vale para os parâmetros, as regras exclusivas e as listas (`canWriteDetectionRules`).
    - A rota pede `cloud_accounts:write`, e o serviço confere o papel.
    - Toda escrita vai para a trilha do cliente com o antes e o depois: `detection_tuning.implement` na primeira vez e
      `detection_tuning.update` nas seguintes, além das ações de regra e de lista que já existiam.
  - **Painel (Casos de uso):**
    - Sai o texto "O que vale implementar neste cliente. 'Pedir à Verax'...".
    - Toda sugestão tem **Implementar**:
      - abre a regra da rota de login já preenchida, a regra de IOC, a lista vazia ou os parâmetros do caso de uso;
      - a fonte que falta leva a Contas de nuvem.
    - Depois de implementado, tudo fica editável:
      - a lista "Casos de uso ajustados", com Editar, Desligar ajuste e Voltar ao padrão;
      - o Editar da regra exclusiva;
      - o nome e a descrição da lista.
    - O detalhe do caso de uso mostra os parâmetros que valem. O pedido antigo ("Pedido à Verax há...") segue aparecendo.
- **Compatibilidade:**
  - **Painel novo com servidor antigo:** os parâmetros respondem 404.
    - O painel trata isso como servidor de antes, sem erro: o administrador do cliente só lê, com o aviso de que o
      Implementar chega com a atualização.
    - A equipe da Verax segue cadastrando como antes.
  - **Painel antigo com servidor novo:** as respostas que já existiam não mudaram de formato, e o
    `POST /v1/detection-coverage/requests` (o "Pedir à Verax") segue aceito.
- **Arquivos:**
  - `packages/shared/src/detection-tuning.ts`
  - `apps/api/src/detection-rules/` (`detection-tunings.*`, `tuning.ts`)
  - `apps/api/src/weblogs/` (`rules.ts`, `engine.ts`, `collect/`)
  - `apps/web/src/pages/admin/detection-rules-page.tsx`
  - `apps/web/src/features/detection-rules/tuning-panel.tsx`
  - os mocks
- **Dependências novas:** nenhuma.
- **Migration:** `20261210120000_detection_tuning`.
  - Só cria a tabela, com CHECK do id do caso de uso, do objeto JSON e do tamanho.
  - É aditiva: o padrão vale sem linha.
- **Testes:**
  - shared: limites, passo e frases.
  - API, unidade: `login-tuning.test.ts`, com o limite, a janela, endereços diferentes que não se somam e o
    multiplicador por cima.
  - API, banco (`test/detection-tunings.test.ts`):
    - implementar, mudar e desligar;
    - a trilha com o antes e o depois;
    - os papéis;
    - o isolamento entre clientes;
    - o worker lendo o ajuste.
  - API, banco: `test/detection-rules.test.ts`, que agora espera os dois administradores gravando.
  - Painel, unidade: a tela, os mocks e o servidor de antes.
  - e2e: `regras.mock.spec.ts`, com implementar, editar e desligar.
- **Definição de pronto:** critérios de aceite ✔ · testes ✔ · lint ✔ · tipos ✔ · dependências ✔ · regras de segurança ✔
- **Teste manual:** na demonstração, como administrador do cliente, em Casos de uso:
  - "Ajustar 'Força bruta e adivinhação de senha'" → Implementar → mudar falhas e janela → conferir a frase → Implementar;
  - depois, Editar → Desligar ajuste.
- **Riscos e pendências:**
  - O agrupamento por conta não existe: o log do ALB não traz a conta, então as falhas contam sempre por endereço e por
    rota. Isso está dito na tela.
  - As regras do Wazuh do mesmo caso de uso (100401 e as de fábrica) seguem sem parâmetro: o `CLAUDE.md` proíbe
    correlação nova no XML.
  - O fator do endereço compartilhado (5×) e a janela da distribuída (15 min) ficaram fixos.
  - Nada em `node.conf`, IAM, `infra/` ou `.github/`.
