// Aplica o tema antes da primeira pintura, sem piscar. Arquivo externo (e não script inline) porque a CSP do
// painel só permite scripts do próprio domínio.
(function () {
  try {
    // Sem escolha guardada, o claro (o padrão desde 10/12/2026); "Sistema" só quando a pessoa o escolhe.
    var stored = window.localStorage.getItem('verax.theme');
    var theme =
      stored === 'dark'
        ? 'dark'
        : stored === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light';
    document.documentElement.dataset.theme = theme;
  } catch {
    document.documentElement.dataset.theme = 'light';
  }
})();
