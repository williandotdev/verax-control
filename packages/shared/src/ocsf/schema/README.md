# Esquema do OCSF 1.10.0: recorte para os testes da exportação

Os arquivos `*.json` desta pasta são um recorte do JSON Schema oficial do
[Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io), versão **1.10.0** (tag `1.10` de
[ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema), publicada em 20/11/2026). Servem só aos testes
(`../ocsf.test.ts`), que conferem cada registro da exportação contra eles; não entram no pacote das telas.

## Licença e atribuição

O esquema do OCSF é © OCSF a Series of LF Projects, LLC, distribuído sob a **Apache License 2.0**, e inclui o ICD
Schema desenvolvido pela Symantec, uma divisão da Broadcom. O texto da licença está em [`LICENSE`](LICENSE) e o aviso do
projeto em [`NOTICE`](NOTICE), copiados sem mudança da tag `1.10` (conferidos em 04/12/2026).

**Modificação (Apache-2.0, seção 4b):** os arquivos foram gerados pela Verax a partir do JSON Schema oficial, tirando os
atributos opcionais que a exportação não emite, só de objetos fechados (`additionalProperties: false`). Tipos, listas
de valores, obrigatórios e as regras `anyOf`/`oneOf` do que ficou são os do arquivo oficial, sem mudança. O recorte é
mais estrito que o original: um registro que passa nele passa no esquema inteiro.

## De onde vieram

Baixados do servidor oficial em 04/12/2026, que responde a versão `1.10.0` em `https://schema.ocsf.io/api/version`:

| Arquivo                            | Endereço                                                                     | SHA-256 do arquivo baixado                                         |
| ---------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `detection_finding.json`           | `https://schema.ocsf.io/schema/classes/detection_finding?profiles=`          | `3a8ebf7fd7af4d3273d083a8135b9f15b55b9818c9dd97126294fa3fa2254ecd` |
| `detection_finding.cloud.json`     | `https://schema.ocsf.io/schema/classes/detection_finding?profiles=cloud`     | `1fc45179b08a96bed294dd84c3d75f033aa9cd517cf17437c26f5d57f06ef483` |
| `vulnerability_finding.json`       | `https://schema.ocsf.io/schema/classes/vulnerability_finding?profiles=`      | `80df4c6137e528f4126556b95bc19d654f2acd0b6524d7d001d30133e858daa9` |
| `vulnerability_finding.cloud.json` | `https://schema.ocsf.io/schema/classes/vulnerability_finding?profiles=cloud` | `0313fc4f6752a906c1b4fe713aa99b81ae1114515bc54d83609d59424cae0013` |
| `incident_finding.json`            | `https://schema.ocsf.io/schema/classes/incident_finding?profiles=`           | `57689526ec9952cf381031c9979586eeabd437ca0511fcb63be0eb7a0be19c17` |

O servidor publica a versão estável corrente nesses endereços: ao baixar de novo, confira antes em `/api/version`.

## Atualizar (versão nova do OCSF ou atributo novo na exportação)

1. Baixe os cinco arquivos acima numa pasta vazia, com os mesmos nomes.
2. Na raiz do repositório: `node scripts/update-ocsf-schema.mjs <pasta> packages/shared/src/ocsf/schema`. O script não
   acessa a rede; para sem escrever nada se um atributo da lista dele não existir no oficial.
3. Atributo novo: acrescente-o na lista `ALLOWED` do script e gere de novo. Versão nova: troque `OCSF_VERSION`
   (`../ocsf-enums.ts`) e o `VERSION` do script, confira a tabela de enumerações contra o esquema novo e copie de novo o
   `LICENSE` e o `NOTICE` da tag.
4. Rode `pnpm --filter @verax/shared test` e atualize a tabela desta página.
