-- O ponto de retomada da leitura de uma fonte da AWS pelo Wazuh do nó (`AwsSource.resumeFrom`). Sem o marcador que o
-- módulo guarda no próprio volume (o nó trocou de máquina, o volume do manager se perdeu ou voltou de uma cópia antiga), a
-- leitura recomeçava do início da coleta (`collectFrom`) e trazia de novo tudo o que já tinha entrado. Com a coluna, a
-- tarefa `wazuh-config` grava o dia do último evento lido antes de o manager subir ou reiniciar com uma lista nova, ou
-- quando o módulo perde o marcador da fonte, e a lista do manager passa a começar dele.
--
-- Só acrescenta: uma coluna que aceita nulo, sem valor padrão. As fontes que já existem ficam sem ponto de retomada (a
-- leitura delas segue do `collectFrom`, como hoje), e a imagem anterior do nó não lê nem grava a coluna.

-- AlterTable
ALTER TABLE "AwsSource" ADD COLUMN     "resumeFrom" DATE;
