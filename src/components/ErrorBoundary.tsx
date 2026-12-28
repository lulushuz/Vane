import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'Unexpected rendering error.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Unhandled React render error:', error, info.componentStack);
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const isTr = typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('tr');

    return (
      <div
        role="alert"
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: '24px',
          background: 'var(--color-bg-secondary)',
          color: 'var(--color-text-primary)',
          fontFamily: 'var(--font-primary)',
        }}
      >
        <div
          style={{
            maxWidth: '420px',
            width: '100%',
            padding: '24px',
            borderRadius: 'var(--radius-md)',
            background: 'var(--color-bg-card)',
            border: '1px solid var(--color-border-strong)',
            boxShadow: 'var(--shadow-card)',
            display: 'flex',
            flexDirection: 'column',
            gap: '12px',
          }}
        >
          <h1 style={{ margin: 0, fontSize: 'var(--text-lg)', fontWeight: 600 }}>
            {isTr ? 'Arayüz beklenmeyen bir hatayla karşılaştı' : 'The interface encountered an unexpected error'}
          </h1>
          <p
            style={{
              margin: 0,
              fontSize: 'var(--text-sm)',
              color: 'var(--color-text-secondary)',
              wordBreak: 'break-word',
            }}
          >
            {this.state.message}
          </p>
          <button
            type="button"
            onClick={this.handleReload}
            style={{
              alignSelf: 'flex-start',
              padding: '8px 16px',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--color-border-accent)',
              background: 'var(--color-accent)',
              color: 'var(--color-text-primary)',
              fontSize: 'var(--text-sm)',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            {isTr ? 'Yeniden Yükle' : 'Reload'}
          </button>
        </div>
      </div>
    );
  }
}
