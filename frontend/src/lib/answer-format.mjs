/**
 * Split an AI answer into plain and bold pieces, and turn "* " or "- " list markers into bullets.
 * It returns data, not HTML, so an answer can never inject markup into the page.
 */
export function formatAnswer(text) {
  const withBullets = text.replace(/^([ \t]*)[*-][ \t]+/gm, "$1• ");
  return withBullets.split(/(\*\*[^*\n]+\*\*)/).filter(Boolean).map(part =>
    part.length > 4 && part.startsWith("**") && part.endsWith("**")
      ? { text: part.slice(2, -2), bold: true }
      : { text: part, bold: false });
}
