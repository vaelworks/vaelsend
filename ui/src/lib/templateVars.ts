/**
 * Template variable extraction.
 *
 * The admin API validates a template's declared `variables` list against
 * its body (and subject), so the editor recomputes the list from the
 * current text on every edit instead of sending a stale copy. Names are
 * `{{name}}` placeholders (letters, digits, underscores), deduplicated
 * in first-appearance order.
 */

/** Extracts `{{variable}}` names from template text, in order, deduplicated. */
export function extractTemplateVariables(text: string): string[] {
  const seen = new Set<string>();
  const variables: string[] = [];
  for (const match of text.matchAll(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g)) {
    const name = match[1];
    if (name !== undefined && !seen.has(name)) {
      seen.add(name);
      variables.push(name);
    }
  }
  return variables;
}

/** Variables declared by a template draft: subject first, then body. */
export function templateVariablesOf(draft: {
  subject?: string;
  body: string;
}): string[] {
  return extractTemplateVariables(`${draft.subject ?? ""}\n${draft.body}`);
}
