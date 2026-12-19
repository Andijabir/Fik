import type { Metadata } from 'next';
import { Plus_Jakarta_Sans, IBM_Plex_Mono } from 'next/font/google';
import './globals.css';

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-plus-jakarta',
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-ibm-plex-mono',
});

export const metadata: Metadata = {
  title: 'fik — Web Host MCP & API CLI',
  description:
    'Zero-dependency CLI that exposes any web host terminal (cPanel, Plesk, DirectAdmin, Linux) as an authenticated MCP server and REST API over a temporary Cloudflare Tunnel.',
  openGraph: {
    title: 'fik — Web Host MCP & API CLI',
    description:
      'Run "start fik" on your host terminal to spin up an authenticated MCP server, REST API, and temporary Cloudflare Tunnel link for your AI agent.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'fik — Web Host MCP & API CLI',
    description:
      'Run "start fik" on your host terminal to spin up an authenticated MCP server, REST API, and temporary Cloudflare Tunnel link for your AI agent.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${plusJakarta.variable} ${ibmPlexMono.variable}`}>
      <body
        className="min-h-screen bg-[#F8FAFC] font-sans text-[#0F172A] antialiased selection:bg-[#0F172A] selection:text-white"
        suppressHydrationWarning
      >
        {children}
      </body>
    </html>
  );
}
