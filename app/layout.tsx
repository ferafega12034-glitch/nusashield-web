import type {Metadata} from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'NusaShield AI-SAST — Hybrid AI Source Code Security Auditor',
  description:
    'Platform Hybrid AI-SAST & Source Code Security Auditor untuk mengamankan kode sumber layanan publik (Smart Governance / SPBE) dan aplikasi UMKM digital (Digital Empowerment).',
  openGraph: {
    title: 'NusaShield AI-SAST — Hybrid AI Source Code Security Auditor',
    description:
      'Platform Hybrid AI-SAST & Source Code Security Auditor untuk mengamankan kode sumber layanan publik (Smart Governance / SPBE) dan aplikasi UMKM digital (Digital Empowerment).',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'NusaShield AI-SAST — Hybrid AI Source Code Security Auditor',
    description:
      'Platform Hybrid AI-SAST & Source Code Security Auditor untuk mengamankan kode sumber layanan publik (Smart Governance / SPBE) dan aplikasi UMKM digital (Digital Empowerment).',
  },
};

export default function RootLayout({children}: {children: React.ReactNode}) {
  return (
    <html lang="id" className="dark">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        <link
          rel="stylesheet"
          href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap"
        />
      </head>
      <body
        suppressHydrationWarning
        className="bg-[#060D1A] text-slate-100 font-sans antialiased selection:bg-[#00F0FF]/20 selection:text-[#00F0FF]"
      >
        {children}
      </body>
    </html>
  );
}
