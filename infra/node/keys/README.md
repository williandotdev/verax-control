# Chaves públicas de release do nó

As chaves desta pasta conferem a assinatura do manifesto de cada versão do nó (`manifest.json` do release
`node-v<versão>` no GitHub). O conferente é `bin/verify-release.sh`, que usa só o `openssl`, sem o `gh` e sem rede.
Elas vão dentro do pacote do nó (`verax-node/keys/`).

- **Formato:** `release-<chave>-v<versão>.pem`, uma pública EC P-256 (PEM) por chave de release. O verificador recusa
  uma pasta com qualquer outra coisa chamada `release-*.pem`.
  - `release-node-manifest-aws-v1.pem`: a chave do KMS da AWS, que assina as versões desde a saída da GCP.
  - `release-node-manifest-v1.pem`: a chave do Cloud KMS, que assinou até a `node-v1.6.0`. Fica enquanto houver nó
    instalado só com ela.
- **Origem:** a saída `release_public_key_pem` do Terraform de `infra/aws/envs/release` (antes, `infra/gcp/envs/release`).
  O arquivo entra por PR depois do primeiro `apply` (roteiro em `docs/runbooks/versao-no.md`), com a mesma pública
  copiada em `apps/control-plane/src/provisioning/release-keys.ts`. Nenhuma chave privada passa pelo repositório: a
  privada nunca sai do KMS.
- **Confiança:** o nó confere uma versão nova com as chaves do pacote **já instalado**, nunca com as do pacote novo.
  Quem trocasse o pacote trocaria a chave junto.
- **Troca de chave:** a versão nova da chave entra aqui e a antiga fica por pelo menos uma versão publicada, para todo nó
  ter recebido a nova antes de a antiga sair.
- **Revogação:** apague o arquivo e publique uma versão nova. Os nós que a instalarem deixam de aceitar manifestos
  assinados com a chave apagada.
