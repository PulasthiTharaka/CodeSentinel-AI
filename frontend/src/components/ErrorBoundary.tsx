import { Component, type ReactNode } from 'react';

export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <main className="grid min-h-screen place-content-center gap-3 p-6 text-center">
        <h1 className="text-xl">This page stopped working</h1>
        <p className="text-muted">Reload to continue. Saved scans are not affected.</p>
        <button type="button" className="btn-primary mx-auto" onClick={() => window.location.assign('/')}>Reload</button>
      </main>
    );
  }
}
