import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'An unexpected error occurred while rendering the workspace.',
    };
  }

  componentDidCatch(error: Error) {
    console.error('Workspace render error:', error);
  }

  handleReload = () => {
    window.location.reload();
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-[#fffaf5] text-stone-900 p-6">
          <div className="max-w-md w-full bg-white border border-orange-200 rounded-2xl p-6 shadow-sm space-y-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-rose-50 border border-rose-200 flex items-center justify-center text-rose-600 shrink-0">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <h1 className="text-base font-semibold text-stone-900 font-display">
                  Unable to display workspace
                </h1>
                <p className="text-xs text-stone-500">
                  Something went wrong while loading the interface.
                </p>
              </div>
            </div>
            <p className="text-sm text-stone-700 bg-orange-50/70 border border-orange-200/70 rounded-lg p-3 break-words">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={this.handleReload}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-orange-600 rounded-lg hover:bg-orange-700 transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reload page
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
