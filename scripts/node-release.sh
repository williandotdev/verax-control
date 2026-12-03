#!/bin/bash
# Peças do workflow `Versão do nó` (.github/workflows/versao-no.yml): o pacote do nó, o manifesto da versão e a
# assinatura no KMS da AWS. Roda na raiz de um clone do repositório (o `package` lê o commit pelo git, não pela pasta).
#
#   node-release.sh package <commit> <saída.tar.gz>
#     O pacote do nó daquele commit, igual byte a byte em qualquer máquina: o que o deploy.sh copia para a VM
#     (infra/node, menos os testes, mais a configuração e os scripts de infra/wazuh que o perfil standard usa), lido
#     dos objetos do git (`git archive`), com data, dono e permissões fixos e o gzip sem nome nem hora. Quem quiser
#     auditar refaz o pacote a partir da tag e compara o SHA-256.
#
#   node-release.sh panel <commit> <pasta dist> <dist-hosting.json> <saída panel-<commit>.tar.gz>
#     O bundle do painel da versão (CP-09; a atualização da frota publica este mesmo arquivo em cada site): o build único
#     do apps/web (`dist/` e a configuração-modelo `dist-hosting.json`, com o marcador `{tenant}` na API) num tar ustar
#     com data (a do commit), dono e permissões fixos, ordem por nome e o gzip sem nome nem hora, no formato que o plano
#     de controle lê (`apps/control-plane/src/provisioning/panel-bundle.ts`: só arquivos e pastas, o `index.html` na raiz
#     de `dist/`).
#
#   node-release.sh demo <commit> <pasta dist> <dist-hosting.json> <saída demo-<commit>.tar.gz>
#     O build de demonstração da versão (`pnpm --filter @verax/web build:demo`, a "API" simulada no navegador), no mesmo
#     formato do bundle do painel, mas de um site só: a configuração sem o marcador `{tenant}`. A frota na AWS o publica
#     na Demonstração (control.veraxsistemas.com.br) junto com a versão (decisão de 02/12/2026).
#
#   node-release.sh installer <commit> <release node-vX.Y.Z> <saída verax-install.sh>
#     O instalador da VM própria do cliente (infra/node/bin/verax-install.sh) daquele commit, com a versão, o
#     verificador do manifesto (bin/verify-release.sh) e as chaves públicas de release (infra/node/keys) do mesmo commit
#     embutidos: na VM, ele confere o manifesto sem baixar nada em que confiar. Igual byte a byte em qualquer máquina.
#
#   node-release.sh manifest --commit <c> --release node-vX.Y.Z --api-digest sha256:… --migrate-digest sha256:…
#                            --package <verax-node.tar.gz> --repository <dono/repo> [--panel <panel-<commit>.tar.gz>]
#                            [--installer <verax-install.sh>] [--demo <demo-<commit>.tar.gz>]
#     O manifest.json na saída padrão: o commit, a versão, o SHA-256 do pacote, as imagens do Verax no GHCR pelo digest
#     e as imagens de terceiros exatamente como os compose do próprio pacote as fixam (pelo digest). As de terceiros
#     (Wazuh, PostgreSQL, cloudflared) não são copiadas pela Verax: o nó as baixa da origem. Uma imagem de terceiro sem
#     digest no compose, ou uma imagem por variável que não seja a da API ou das migrations, para tudo. Com --panel, o
#     campo `panel` (o endereço do bundle no release e o SHA-256 dele), sem o qual a versão não vai para a frota. Com
#     --installer, o campo `installer` (o nome do asset e o SHA-256 dele), que o console mostra no comando de instalação.
#     Com --demo, o campo `demo` (o endereço do build de demonstração no release e o SHA-256 dele).
#
#   node-release.sh sign --key <arn:aws:kms:<região>:<conta>:key/<id>> --manifest <arquivo> --out <arquivo.sig>
#                        --node-package-dir <pasta verax-node extraída do pacote>
#     Assina o SHA-256 do manifesto com a chave de release no KMS da AWS (`aws kms sign`, MessageType DIGEST,
#     ECDSA_SHA_256; as credenciais vêm do ambiente, nunca em argumento: no workflow, o papel assumido pela federação do
#     GitHub) e só grava a assinatura depois de conferir que a resposta veio dessa chave, nesse algoritmo, e que o
#     verificador e as chaves do próprio pacote (bin/verify-release.sh e keys/) a aceitam.
set -euo pipefail
export LC_ALL=C

die() {
  echo "node-release: $*" >&2
  exit 1
}
usage() {
  awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2
  exit 2
}

commit_re='^[0-9a-f]{40}$'
digest_re='^sha256:[0-9a-f]{64}$'
release_re='^node-v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$'
repository_re='^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$'
# Uma referência de imagem de terceiro: nome (com registro opcional), tag opcional e o digest obrigatório.
third_party_re='^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$'
# O ARN de uma chave do KMS da AWS (nunca um apelido: a resposta do Sign traz o ARN, que é comparado com este).
kms_key_arn_re='^arn:aws:kms:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

package() { # <commit> <saída.tar.gz>
  (($# == 2)) || usage
  local commit=$1 out=$2 epoch
  [[ $commit =~ $commit_re ]] || die "commit inválido: $commit"
  git cat-file -e "$commit^{commit}" 2>/dev/null || die "o commit $commit não está neste clone."
  mkdir -p "$work/src" "$work/stage/verax-node/wazuh/config"
  git archive --format=tar "$commit" -- infra/node infra/wazuh/scripts infra/wazuh/config/indexer \
    infra/wazuh/config/manager | tar -x -C "$work/src"
  [[ -f $work/src/infra/node/bin/install.sh ]] || die "o commit $commit não tem o pacote do nó (infra/node)."
  cp -R "$work/src/infra/node/." "$work/stage/verax-node/"
  rm -rf "$work/stage/verax-node/tests"
  cp -R "$work/src/infra/wazuh/scripts" "$work/stage/verax-node/wazuh/"
  cp -R "$work/src/infra/wazuh/config/indexer" "$work/src/infra/wazuh/config/manager" "$work/stage/verax-node/wazuh/config/"
  # Data do commit em tudo, dono root, permissões sem escrita para grupo e outros (o executável continua executável),
  # ordem por nome e sem atime/ctime: o mesmo commit dá sempre os mesmos bytes (reproducible-builds.org, "Archives").
  epoch=$(git show -s --format=%ct "$commit")
  tar --sort=name --format=posix --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
    -C "$work/stage" -cf - verax-node | gzip -9n >"$work/package.tar.gz"
  mv "$work/package.tar.gz" "$out"
}

panel() { # <commit> <pasta dist> <dist-hosting.json> <saída.tar.gz> [panel|demo]
  (($# == 4 || $# == 5)) || usage
  local commit=$1 dist=$2 config=$3 out=$4 kind=${5:-panel} epoch
  [[ $kind == panel || $kind == demo ]] || usage
  [[ $commit =~ $commit_re ]] || die "commit inválido: $commit"
  [[ ${out##*/} == "$kind-$commit.tar.gz" ]] || die "o bundle se chama $kind-$commit.tar.gz (veio ${out##*/})."
  [[ -f $dist/index.html ]] || die "o build não tem $dist/index.html."
  [[ -f $config ]] || die "falta a configuração do build: $config"
  jq -e '(.headers | type == "array" and length > 0) and (.rewrites | type == "array")' "$config" >/dev/null 2>&1 ||
    die "$config não é a configuração do Firebase Hosting (headers e rewrites)."
  if [[ $kind == panel ]]; then
    # A configuração-modelo do build único: a CSP de cada site sai dela trocando o marcador pelo cliente do site.
    grep -qF '{tenant}' "$config" || die "$config não é do build único (falta o marcador {tenant} na API)."
  else
    # A demonstração é um site só: a configuração já é a dela, sem marcador.
    ! grep -qF '{tenant}' "$config" || die "$config é do build único do painel, não o da demonstração."
  fi
  # Só arquivos e pastas: link, dispositivo e afins o plano de controle recusaria.
  if [[ -n $(find "$dist" ! -type f ! -type d -print -quit) ]]; then
    die 'o build do painel tem algo que não é arquivo nem pasta.'
  fi
  epoch=$(git show -s --format=%ct "$commit" 2>/dev/null) || die "o commit $commit não está neste clone."
  mkdir -p "$work/panel"
  cp -R "$dist" "$work/panel/dist"
  cp "$config" "$work/panel/dist-hosting.json"
  # O ustar recusa caminho acima de 255 bytes, em vez de cair num cabeçalho pax que o leitor não aceita.
  tar --sort=name --format=ustar --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
    -C "$work/panel" -cf "$work/panel.tar" dist dist-hosting.json 2>"$work/panel.err" ||
    die "o bundle do painel não coube no formato ustar: $(head -c 300 "$work/panel.err")"
  gzip -9n <"$work/panel.tar" >"$work/panel.tar.gz"
  mv "$work/panel.tar.gz" "$out"
}

installer() { # <commit> <release> <saída verax-install.sh>
  (($# == 3)) || usage
  local commit=$1 release=$2 out=$3 src=$work/installer keys key count
  [[ $commit =~ $commit_re ]] || die "commit inválido: $commit"
  [[ $release =~ $release_re ]] || die "versão inválida: $release (use node-vX.Y.Z)"
  [[ ${out##*/} == verax-install.sh ]] || die "o instalador se chama verax-install.sh (veio ${out##*/})."
  git cat-file -e "$commit^{commit}" 2>/dev/null || die "o commit $commit não está neste clone."
  mkdir -p "$src"
  git archive --format=tar "$commit" -- infra/node/bin/verax-install.sh infra/node/bin/verify-release.sh infra/node/keys |
    tar -x -C "$src" || die "o commit $commit não tem o instalador (infra/node/bin/verax-install.sh)."
  shopt -s nullglob
  keys=("$src"/infra/node/keys/release-*.pem)
  shopt -u nullglob
  ((${#keys[@]} > 0)) || die "o commit $commit não tem chave de release (infra/node/keys/release-*.pem)."
  # As três marcas do instalador, cada uma uma vez só: uma marca renomeada faria a troca não acontecer em silêncio.
  local release_line="installer_release=''" verifier_line="  base64 -d <<'VERAX_VERIFIER'"
  local keys_line="  cat <<'VERAX_RELEASE_KEYS'"
  for key in "$release_line" "$verifier_line" "$keys_line"; do
    count=$(grep -cxF -- "$key" "$src/infra/node/bin/verax-install.sh" || true)
    [[ $count == 1 ]] || die "a marca \"$key\" não aparece uma vez só no instalador."
  done
  # O verificador em base64 (linhas de 76) e uma linha `<nome> <chave em base64>` por chave, como no script de boot
  # do módulo do nó.
  base64 -w76 <"$src/infra/node/bin/verify-release.sh" >"$work/installer-verifier"
  for key in "${keys[@]}"; do printf '%s %s\n' "${key##*/}" "$(base64 -w0 <"$key")"; done >"$work/installer-keys"
  awk -v release="$release" -v verifier="$work/installer-verifier" -v keys="$work/installer-keys" \
    -v release_line="$release_line" -v verifier_line="$verifier_line" -v keys_line="$keys_line" '
    $0 == release_line { print "installer_release=\047" release "\047"; next }
    { print }
    $0 == verifier_line { while ((getline line < verifier) > 0) print line }
    $0 == keys_line { while ((getline line < keys) > 0) print line }
  ' "$src/infra/node/bin/verax-install.sh" >"$work/verax-install.sh"
  bash -n "$work/verax-install.sh" || die 'o instalador montado não passa no bash -n.'
  chmod 0755 "$work/verax-install.sh"
  mv "$work/verax-install.sh" "$out"
}

manifest() {
  local commit='' release='' api_digest='' migrate_digest='' package_file='' repository='' panel_file=''
  local installer_file='' demo_file=''
  while (($#)); do
    (($# >= 2)) || usage
    case $1 in
      --commit) commit=$2 ;;
      --release) release=$2 ;;
      --api-digest) api_digest=$2 ;;
      --migrate-digest) migrate_digest=$2 ;;
      --package) package_file=$2 ;;
      --repository) repository=$2 ;;
      --panel) panel_file=$2 ;;
      --installer) installer_file=$2 ;;
      --demo) demo_file=$2 ;;
      *) usage ;;
    esac
    shift 2
  done
  [[ $commit =~ $commit_re ]] || die "commit inválido: $commit"
  [[ $release =~ $release_re ]] || die "versão inválida: $release (use node-vX.Y.Z)"
  [[ $api_digest =~ $digest_re && $migrate_digest =~ $digest_re ]] || die 'digests inválidos (sha256:<64 hexadecimais>).'
  [[ $repository =~ $repository_re ]] || die "repositório inválido: $repository"
  [[ -f $package_file ]] || die "pacote não encontrado: $package_file"
  if [[ -n $panel_file ]]; then
    [[ -f $panel_file ]] || die "bundle do painel não encontrado: $panel_file"
    [[ ${panel_file##*/} == "panel-$commit.tar.gz" ]] || die "o bundle do painel deste commit é panel-$commit.tar.gz."
  fi
  if [[ -n $demo_file ]]; then
    [[ -f $demo_file ]] || die "build de demonstração não encontrado: $demo_file"
    [[ ${demo_file##*/} == "demo-$commit.tar.gz" ]] || die "o build de demonstração deste commit é demo-$commit.tar.gz."
  fi
  if [[ -n $installer_file ]]; then
    [[ -f $installer_file ]] || die "instalador não encontrado: $installer_file"
    [[ ${installer_file##*/} == verax-install.sh ]] || die 'o instalador se chama verax-install.sh.'
    grep -qxF "installer_release='$release'" "$installer_file" || die "o instalador não é o de $release."
  fi

  local sha composes compose images third=() ref
  sha=$(sha256sum "$package_file" | cut -d' ' -f1)
  mapfile -t composes < <(tar -tzf "$package_file" | grep -E '^verax-node/compose[A-Za-z0-9.-]*\.yaml$' | sort)
  ((${#composes[@]} > 0)) || die 'o pacote não tem compose.'
  for compose in "${composes[@]}"; do
    images=$(tar -xzOf "$package_file" "$compose" |
      sed -nE 's/^[[:space:]]*image:[[:space:]]*//p' | sed -E 's/[[:space:]]+#.*$//; s/^["'\'']//; s/["'\'']?[[:space:]]*$//')
    while IFS= read -r ref; do
      [[ -n $ref ]] || continue
      # shellcheck disable=SC2016 # os padrões são o texto literal do compose
      case $ref in
        # As duas imagens do Verax: o install.sh escreve as variáveis com o registro e o digest conferidos.
        '${API_IMAGE:?}' | '${MIGRATE_IMAGE:?}') ;;
        '$'*) die "${compose#verax-node/}: imagem por variável que o manifesto não cobre: $ref" ;;
        *)
          [[ $ref =~ $third_party_re ]] || die "${compose#verax-node/}: imagem de terceiro sem digest fixo: $ref"
          third+=("$ref")
          ;;
      esac
    done <<<"$images"
  done
  ((${#third[@]} > 0)) || die 'nenhuma imagem de terceiro nos compose do pacote.'

  local repo_lower=${repository,,} panel_url='' panel_sha='' installer_sha='' demo_url='' demo_sha=''
  if [[ -n $panel_file ]]; then
    panel_url="https://github.com/$repository/releases/download/$release/panel-$commit.tar.gz"
    panel_sha=$(sha256sum "$panel_file" | cut -d' ' -f1)
  fi
  if [[ -n $installer_file ]]; then installer_sha=$(sha256sum "$installer_file" | cut -d' ' -f1); fi
  if [[ -n $demo_file ]]; then
    demo_url="https://github.com/$repository/releases/download/$release/demo-$commit.tar.gz"
    demo_sha=$(sha256sum "$demo_file" | cut -d' ' -f1)
  fi
  printf '%s\n' "${third[@]}" | sort -u | jq -R . | jq -s \
    --arg commit "$commit" \
    --arg release "$release" \
    --arg released_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg url "https://github.com/$repository/releases/download/$release/verax-node.tar.gz" \
    --arg sha "$sha" \
    --arg api "ghcr.io/$repo_lower/api@$api_digest" \
    --arg migrate "ghcr.io/$repo_lower/migrate@$migrate_digest" \
    --arg notes "https://github.com/$repository/releases/tag/$release" \
    --arg panel_url "$panel_url" \
    --arg panel_sha "$panel_sha" \
    --arg installer_sha "$installer_sha" \
    --arg demo_url "$demo_url" \
    --arg demo_sha "$demo_sha" \
    '{
      schema: 1,
      kind: "verax-node-release",
      version: $commit,
      release: $release,
      releasedAt: $released_at,
      package: {url: $url, sha256: $sha},
      images: {api: $api, migrate: $migrate},
      thirdPartyImages: .,
      notes: $notes
    } + (if $panel_url == "" then {} else {panel: {url: $panel_url, sha256: $panel_sha}} end)
      + (if $installer_sha == "" then {} else {installer: {name: "verax-install.sh", sha256: $installer_sha}} end)
      + (if $demo_url == "" then {} else {demo: {url: $demo_url, sha256: $demo_sha}} end)'
}

sign() {
  local key='' manifest_file='' out='' package_dir=''
  while (($#)); do
    (($# >= 2)) || usage
    case $1 in
      --key) key=$2 ;;
      --manifest) manifest_file=$2 ;;
      --out) out=$2 ;;
      --node-package-dir) package_dir=$2 ;;
      *) usage ;;
    esac
    shift 2
  done
  [[ $key =~ $kms_key_arn_re ]] || die 'chave do KMS inválida (arn:aws:kms:<região>:<conta>:key/<id>).'
  [[ -f $manifest_file ]] || die "manifesto não encontrado: $manifest_file"
  [[ -n $out ]] || usage
  [[ -f $package_dir/bin/verify-release.sh ]] || die 'o pacote não traz o verificador (bin/verify-release.sh).'
  command -v aws >/dev/null || die 'falta o AWS CLI (aws).'

  local region digest_file=$work/manifest.sha256 response signed_by algorithm signature tmp=$work/manifest.sig
  region=$(cut -d: -f4 <<<"$key")
  # Só o SHA-256 do manifesto vai ao KMS (MessageType DIGEST), num arquivo: nem o manifesto nem credencial alguma
  # aparecem na linha de comando de nenhum processo. As credenciais o AWS CLI lê do ambiente.
  openssl dgst -sha256 -binary "$manifest_file" >"$digest_file"
  response=$(aws kms sign --region "$region" --key-id "$key" --message-type DIGEST --signing-algorithm ECDSA_SHA_256 \
    --message "fileb://$digest_file" --output json) || die 'o KMS da AWS recusou a assinatura.'
  # A resposta diz qual chave assinou e em que algoritmo: os dois têm de ser os pedidos.
  signed_by=$(jq -er '.KeyId | strings' <<<"$response" 2>/dev/null) || die 'resposta do KMS sem a chave.'
  [[ $signed_by == "$key" ]] || die "o KMS assinou com outra chave: $signed_by"
  algorithm=$(jq -er '.SigningAlgorithm | strings' <<<"$response" 2>/dev/null) || die 'resposta do KMS sem o algoritmo.'
  [[ $algorithm == ECDSA_SHA_256 ]] || die "o KMS assinou com outro algoritmo: $algorithm"
  signature=$(jq -er '.Signature | strings' <<<"$response" 2>/dev/null) || die 'resposta do KMS sem assinatura.'
  [[ $signature =~ ^[A-Za-z0-9+/]{8,200}={0,2}$ ]] || die 'assinatura do KMS fora do formato (base64).'

  base64 -d <<<"$signature" >"$tmp" || die 'assinatura do KMS que não decodifica.'
  bash "$package_dir/bin/verify-release.sh" "$manifest_file" "$tmp" >&2 ||
    die 'a assinatura não fecha com as chaves do pacote (keys/release-*.pem): a pública desta chave está no commit?'
  mv "$tmp" "$out"
}

(($# >= 1)) || usage
command=$1
shift
case $command in
  package) package "$@" ;;
  installer) installer "$@" ;;
  panel) (($# == 4)) || usage; panel "$@" panel ;;
  demo) (($# == 4)) || usage; panel "$@" demo ;;
  manifest) manifest "$@" ;;
  sign) sign "$@" ;;
  *) usage ;;
esac
