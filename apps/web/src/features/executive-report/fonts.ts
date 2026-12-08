import monoMedium from '@fontsource/jetbrains-mono/files/jetbrains-mono-latin-500-normal.woff2?url';
import monoRegular from '@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2?url';

/**
 * A fonte mono do PDF (JetBrains Mono, OFL, do `@fontsource`), com nome próprio: carrega só aqui e não muda a fonte do
 * painel. Pela API FontFace, que a CSP aceita (o arquivo vem do próprio painel). A sans é a Inter Variable que a base
 * visual (`@verax/ui-theme`) já carrega.
 */
const DOCUMENT_FONTS: readonly [family: string, url: string, weight: string][] = [
  ['Verax Doc Mono', monoRegular, '400'],
  ['Verax Doc Mono', monoMedium, '500'],
];
let fontsRequested = false;

export function loadDocumentFonts(): void {
  if (fontsRequested || typeof FontFace === 'undefined' || !('fonts' in document)) return;
  fontsRequested = true;
  for (const [family, url, weight] of DOCUMENT_FONTS) {
    const face = new FontFace(family, `url("${url}") format("woff2")`, { weight, style: 'normal' });
    document.fonts.add(face);
    // Sem a fonte, o PDF sai na do sistema: não é erro para mostrar.
    void face.load().catch(() => undefined);
  }
}
