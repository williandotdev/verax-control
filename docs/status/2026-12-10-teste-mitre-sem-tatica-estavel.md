# Teste do MITRE sem tática, sem falha por tempo no CI (10/12/2026)

- **Por quê:** o teste "diz quantos alertas não têm tática…", em `apps/web/src/pages/detections-page.test.tsx`, falhou
  no CI em dois commits seguidos da main (#335 e #336), sem defeito na tela. Ele esperava o texto com o prazo padrão
  de 1 s, mas o texto só aparece depois de duas respostas (a matriz vazia e o resumo). Com a suíte inteira em paralelo
  no executor do GitHub, 1 s não basta.
- **O que mudou:** só no teste. As cinco esperas do bloco "MITRE ATT&CK sem tática nenhuma" passam a usar o `SLOW`
  do próprio arquivo (12 s), como o resto da suíte já faz para o que depende de várias respostas. A ordem
  `renderAt` → `server.use` continua a mesma: o `renderAt` registra as respostas padrão por cima das que já existem,
  então as do teste precisam vir depois.
- **Dependências novas:** nenhuma. **Migration:** nenhuma.
- **Testes:** o arquivo inteiro passa (82 testes) e o bloco passou em duas rodadas seguidas.
