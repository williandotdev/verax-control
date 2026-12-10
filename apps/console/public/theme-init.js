// Aplica o tema antes da primeira pintura, sem piscar. Arquivo externo (e não script inline) porque a CSP do console
// só permite scripts da própria origem (apps/control-plane/src/admin/console-assets.ts). Molde do painel.
(function () {
  try {
    // Sem escolha guardada, o claro (o padrão desde 10/12/2026); "Sistema" só quando a pessoa o escolhe.
    var stored = window.localStorage.getItem('verax.console.theme');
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
