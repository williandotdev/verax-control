# 990406: quem redefiniu a senha não é acesso indevido (04/12/2026)

- **Por quê:** no cliente piloto, os quatro primeiros achados 990406 (falhas de login seguidas de sucesso) eram de clientes
  finais que erraram a senha de 7 a 15 vezes, passaram pela recuperação de senha e entraram. Saíam altos, com e-mail.
- **Desenho escolhido: rebaixar, não suprimir.** Com a passagem pela recuperação de senha entre as falhas e o sucesso, a
  990406 desce dois degraus (alta para baixa, nível 4; crítica para média, nível 7), com a nota `password_reset` na
  evidência e o motivo no evento. Calar daria ao atacante um jeito de apagar o achado com uma requisição a mais; baixo, ele
  fica na lista com as rotas e as amostras, sem e-mail. A crítica (50 falhas ou mais) desce só até média: 50 erros em uma
  hora não é digitação, e uma força bruta lenta, abaixo da 990405, que toca a recuperação antes de entrar, continua na
  fila. Sem recuperação, nada muda. Desenho em `docs/ARQUITETURA.md` ("990406: falhas de login e depois sucesso, e a senha
  redefinida").
  - **Passagem:** a rota declarada `reset` com o código de sucesso dela, ou um `POST`, `PUT` ou `PATCH` num caminho com
    as palavras de recuperação (`login-paths.ts`, `isPasswordResetPath`) respondido com 2xx ou 3xx; o `GET` que só abre a
    tela, o 404, o barrado pelo WAF, o `HEAD`, o `OPTIONS` e a tentativa contada numa rota de login que não é de
    recuperação (a rota comum) não contam.
  - **Não rebaixa:** passagem antes das falhas, ou falhas depois da **primeira** passagem que chegam sozinhas ao limite
    (intercalar a recuperação com os palpites não adianta); passagem só depois do sucesso; a própria rota é de
    recuperação, inclusive abaixo de `/login` (`/login/reset-password/code` tem rota própria, `/login/{reset}`);
    ferramenta de ataque ou sonda a caminho sensível do mesmo cliente na janela; falhas sem a série de 10 s (o teto de
    memória).
  - **Ajustes da revisão (07/12/2026):** as falhas não explicadas passaram a contar desde a primeira passagem, e não da
    última (com 60 palpites intercalados com a recuperação, a 990406 saía média em vez de crítica; devagar, abaixo da
    990405, saía baixa); a recuperação abaixo do segmento de login ganhou rota própria e a tentativa numa rota que não é
    de recuperação deixou de valer como passagem (o 200 do código de redefinição rebaixava a força bruta nele); pelo
    caminho reconhecido, só o envio (`POST`, `PUT`, `PATCH`) conta.
  - **Rota sensível fora do padrão depois do sucesso:** avaliado e deixado como pendência (pede o perfil de rotas por
    conta); hoje só a sonda e a ferramenta seguram o rebaixamento.
- **Memória:** uma marca por cliente e slot (`Slot.resets`, o horário da primeira passagem), com teto próprio (`maxResetMarks`, 8 mil, dividido entre as
  fontes); cheio, a marca nova não entra e a 990406 não é rebaixada. Nada da linha é guardado (só a evidência mínima do
  achado, como antes).
- **Arquivos:** `apps/api/src/weblogs/` (`login-paths.ts`, `tally.ts`, `rules.ts`, `limits.ts`, `evidence.ts` e os testes
  `rules.test.ts`, `hostile.test.ts`, `engine.test.ts`, `path.test.ts`), `apps/web/src/features/web-attacks/`
  (`evidence-labels.ts` e o teste), `detections/catalog/SC-0002.json`, `docs/ARQUITETURA.md`.
- **Migration:** nenhuma. **Dependências novas:** nenhuma. **Infra e IAM:** nada.
- **Testes:** os unitários dos ataques web (`src/weblogs`, com o Postgres descartável do global-setup), com os casos novos
  de recuperação de senha (o do piloto, os degraus, a ordem, os códigos, outro endereço, a rota declarada, a própria rota
  de recuperação, sonda e ferramenta, slots diferentes, teto, proxy que virou direto) e o reconhecimento dos caminhos; na
  revisão, a recuperação intercalada com os palpites (rápida e lenta), o código de redefinição abaixo de `/login` e do
  Keycloak, a rota comum com o teto de rotas cheio, o `GET` e o redirecionamento, e o rótulo comprido.
