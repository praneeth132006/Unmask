import { Component, type ReactNode } from 'react';

/** Keeps one broken screen or card from turning the whole page blank. */
export class ErrorBoundary extends Component<{ children: ReactNode; /** Leave the part out silently (extras such as the recap). */ quiet?: boolean }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  override render() {
    if (!this.state.failed) return this.props.children;
    if (this.props.quiet) return null;
    return (
      <div className="m-4 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] p-4 text-sm text-[var(--text)]" role="alert">
        <p className="font-semibold">Unmask ran into a problem showing this.</p>
        <p className="mt-1 text-[var(--text-2)]">This email was not checked here, so treat it with care. Reload to try again.</p>
        <button type="button" className="mt-3 rounded-lg bg-[var(--accent)] px-3 py-1.5 font-medium text-[var(--on-accent)]" onClick={() => location.reload()}>Reload</button>
      </div>
    );
  }
}
