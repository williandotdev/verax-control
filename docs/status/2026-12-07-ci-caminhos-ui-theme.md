# Workflows do painel e do console também seguem o `packages/ui-theme` (07/12/2026)

- **Por quê:** desde o layout "vidro" (#294), a base visual do painel e do console mora em `packages/ui-theme`. Os
  workflows que publicam o painel (`painel.yml`) e o plano de controle com o console (`plano-controle.yml` e
  `imagem-plano-controle.yml`) só olhavam `apps/web`, `apps/console` e `packages/shared`: uma mudança só no tema não
  publicava nada.
- **O que mudou:** `packages/ui-theme/**` entrou no filtro de caminhos desses três workflows. Nada mais muda.
- **Revisão:** mexe em `.github`; fica para o responsável revisar, sem mesclagem automática.
