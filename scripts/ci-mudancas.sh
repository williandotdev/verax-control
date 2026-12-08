#!/usr/bin/env bash
# Diz se um PR precisa dos jobs pesados do CI (testes, navegador, build, imagens, Terraform, Wazuh de ponta a ponta).
# Entrada: os caminhos que o PR muda, separados por NUL (`git diff -z --no-renames --name-only`). Saída: uma linha só,
# `pesados=true` ou `pesados=false`, no formato do $GITHUB_OUTPUT; o motivo vai para a saída de erro.
#
# `pesados=false` só quando TODO caminho é documentação:
#   - qualquer arquivo em docs/ (nenhum build, teste ou imagem lê a pasta; o ESLint a ignora);
#   - qualquer *.md fora de detections/ (o apps/api/test/detection-coverage/catalog.test.ts lê todo arquivo de
#     detections/: o catálogo como JSON e o resto atrás de dado real).
# O Prettier confere o Markdown, então o job "Lint, formatação e tipos" roda sempre, junto com os scanners de segurança.
# Lista vazia ou qualquer outro caminho dá `pesados=true`: na dúvida, roda tudo.
set -euo pipefail

documentacao() { # <caminho>
  case $1 in
    detections/*) return 1 ;;
    docs/*) return 0 ;;
    *.md) return 0 ;;
  esac
  return 1
}

total=0
outros=0
primeiro=''
while IFS= read -r -d '' path || [[ -n $path ]]; do
  total=$((total + 1))
  if ! documentacao "$path"; then
    outros=$((outros + 1))
    [[ -n $primeiro ]] || primeiro=$path
  fi
done

arquivos() { # <n>
  if (($1 == 1)); then echo '1 arquivo'; else echo "$1 arquivos"; fi
}

if ((total == 0)); then
  echo 'Nenhum arquivo alterado: roda tudo.' >&2
  echo 'pesados=true'
elif ((outros > 0)); then
  # %q: o nome vem do PR; escapado, não quebra a linha nem vira comando do runner.
  printf 'Código ou configuração no PR (%d de %s; o primeiro: %q): roda tudo.\n' "$outros" "$(arquivos "$total")" \
    "$primeiro" >&2
  echo 'pesados=true'
else
  printf 'Só documentação (%s): os jobs pesados ficam para o push na main.\n' "$(arquivos "$total")" >&2
  echo 'pesados=false'
fi
