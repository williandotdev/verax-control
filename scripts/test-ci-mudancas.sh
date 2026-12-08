#!/usr/bin/env bash
# Cenários do scripts/ci-mudancas.sh: o que conta como PR só de documentação (os jobs pesados do CI ficam pulados) e o
# que não conta. Sem git, sem rede e sem tocar na máquina.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ci-mudancas.sh"
falhas=0

caso() { # <true|false esperado> <descrição> [caminhos...]
  local esperado=$1 descricao=$2 saida
  shift 2
  if (($#)); then
    saida=$(printf '%s\0' "$@" | bash "$script" 2>/dev/null)
  else
    saida=$(bash "$script" </dev/null 2>/dev/null)
  fi
  if [[ $saida == "pesados=$esperado" ]]; then
    printf 'ok: %s\n' "$descricao"
  else
    printf 'FALHOU: %s (esperado pesados=%s, veio %q)\n' "$descricao" "$esperado" "$saida" >&2
    falhas=$((falhas + 1))
  fi
}

# Só documentação: os jobs pesados ficam pulados.
caso false 'só o STATUS' docs/STATUS.md
caso false 'uma entrada do registro em docs/status/' docs/status/2026-12-07-exemplo.md docs/status/README.md
caso false 'docs, os .md da raiz e o guia da infra' docs/ARQUITETURA.md README.md CLAUDE.md infra/gcp/GUIA.md
caso false 'arquivo que não é .md dentro de docs/' docs/runbooks/diagrama.png
caso false 'nome com acento e espaço' 'docs/runbooks/instalação no cliente.md'
caso false 'nome com quebra de linha' $'docs/runbooks/a\nb.md'
caso false 'README dentro de apps/' apps/api/src/geo/data/README.md

# Qualquer outra coisa: roda tudo.
caso true 'nenhum arquivo'
caso true 'código' apps/api/src/main.ts
caso true 'documentação e código juntos' docs/STATUS.md apps/web/src/app.tsx
caso true 'o código depois de muita documentação' docs/a.md docs/b.md README.md packages/shared/src/index.ts
caso true 'workflow' .github/workflows/ci.yml
caso true 'este classificador' scripts/ci-mudancas.sh
caso true '.md em detections/ (o teste do catálogo lê todo arquivo da pasta)' detections/README.md
caso true '.md no catálogo de detecções' detections/catalog/nota.md
caso true 'pasta com nome parecido com docs' docs-antigos/x.ts
caso true 'extensão depois do .md' apps/web/README.md.ts
caso true '.MD em maiúsculas' NOTAS.MD
caso true 'licença' LICENSE
caso true 'lockfile' pnpm-lock.yaml
caso true 'caminho vazio' ''

if ((falhas > 0)); then
  echo "$falhas cenário(s) falharam." >&2
  exit 1
fi
echo 'Todos os cenários passaram.'
