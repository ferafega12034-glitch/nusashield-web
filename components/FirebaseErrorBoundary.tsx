'use client';

import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface FirebaseErrorBoundaryProps {
  children: React.ReactNode;
}

interface FirebaseErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export default class FirebaseErrorBoundary extends React.Component<
  FirebaseErrorBoundaryProps,
  FirebaseErrorBoundaryState
> {
  constructor(props: FirebaseErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      message: '',
    };
  }

  static getDerivedStateFromError(error: Error): FirebaseErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'Terjadi kesalahan pada koneksi basis data.',
    };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    console.error('ErrorBoundary caught error:', error, errorInfo);
  }

  handleReset = () => {
    this.setState({ hasError: false, message: '' });
  };

  render() {
    if (this.state.hasError) {
      let friendlyMessage =
        'Terjadi kendala saat mengakses layanan basis data atau autentikasi.';
      try {
        const parsed = JSON.parse(this.state.message);
        if (parsed && typeof parsed.error === 'string') {
          if (parsed.error.toLowerCase().includes('permission')) {
            friendlyMessage =
              'Akses basis data ditolak oleh aturan keamanan Firestore. Pastikan Anda sudah masuk dengan akun yang sah.';
          } else {
            friendlyMessage = parsed.error;
          }
        }
      } catch {
        friendlyMessage = this.state.message || friendlyMessage;
      }

      return (
        <div className="min-h-screen bg-[#060D1A] text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-md w-full bg-[#0B1528] border border-rose-800/70 rounded-2xl p-6 space-y-4">
            <div className="flex items-center gap-3 text-rose-400">
              <AlertTriangle className="w-6 h-6 shrink-0" />
              <h2 className="text-base font-bold text-white">
                Gangguan Sesi &amp; Basis Data
              </h2>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{friendlyMessage}</p>
            <button
              type="button"
              onClick={this.handleReset}
              className="w-full py-2.5 px-4 bg-[#00F0FF] hover:bg-[#00F0FF]/90 text-[#060D1A] font-bold text-xs rounded-lg transition-colors flex items-center justify-center gap-2 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Muat Ulang Tampilan</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
