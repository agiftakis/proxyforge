/** Whether a keyboard event belongs to a modal dialog, so that screen-level
 * shortcuts (Ctrl+Enter to send or forward, Esc to cancel) stay out of its way.
 * A modal <dialog> traps focus, so its events target elements inside it; the
 * :modal check also covers the moment before focus moves into the dialog. */
export function isInModalDialog(event: KeyboardEvent): boolean {
  if (document.querySelector("dialog:modal") !== null) return true;
  const target = event.target;
  return target instanceof Element && target.closest("dialog") !== null;
}
