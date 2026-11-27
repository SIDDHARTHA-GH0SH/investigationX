import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle } from 'lucide-react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error handled cleanly by fallback UI without storing or transmitting user input
  }

  private handleReload = () => {
    this.setState({ hasError: false });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="sentinel-backdrop flex min-h-screen items-center justify-center px-4">
          <div className="glass-panel max-w-md rounded-2xl p-8 text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400 ring-1 ring-rose-500/35">
              <AlertTriangle className="h-6 w-6" aria-hidden="true" />
            </div>
            <h1 className="mt-4 font-display text-xl font-bold text-white">
              Something interrupted the scanner
            </h1>
            <p className="mt-2 text-sm text-slate-300">
              No email data was stored. Reset the view to start a fresh scan.
            </p>
            <button
              type="button"
              onClick={this.handleReload}
              className="mt-6 min-h-[42px] rounded-xl bg-[#00F0FF] px-5 py-2.5 text-sm font-semibold text-[#060913] transition-colors hover:bg-[#3df5ff] cursor-pointer"
            >
              Reset Scanner
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
