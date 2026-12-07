-- O Admin master entra em qualquer cliente (decisão de 04/12/2026; docs/ARQUITETURA.md, "Entrada única"). No nó dedicado
-- de um cliente, a sessão aberta pela entrada única do console vale com a senha e o MFA do console (o token prova os dois,
-- `amr`): a conta de suporte da Verax do nó não tem cadastro local (nem senha definitiva, nem MFA do painel). A marca fica
-- na própria sessão, gravada só pelo plugin da entrada única, e o `resolveSession` a lê para dar o MFA por cumprido e não
-- pedir a troca de senha nessa sessão. Toda sessão que já existe (login com senha, ou entrada única no nó da Verax e na
-- célula) fica `false`: nada muda para ela.
--
-- Só acrescenta uma coluna com padrão. A imagem anterior do nó continua funcionando neste esquema (a volta de versão não
-- desfaz migrations): ela não conhece a coluna, cria as sessões dela com o padrão `false` e as lê sem ela.

-- AlterTable
ALTER TABLE "Session" ADD COLUMN "consoleMfa" BOOLEAN NOT NULL DEFAULT false;
