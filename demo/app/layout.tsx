import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], display: "swap" });

export const metadata: Metadata = {
  title: "Prompt Shield — LLM Security Scanner",
  description: "Enterprise-grade prompt injection detection. Catch jailbreaks, system prompt leaks, role-play attacks, and indirect injections before they reach your LLM.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className={`${inter.className} min-h-screen antialiased text-gray-100`}>
        <header className="sticky top-0 z-50 border-b border-[#1a2235]/80 bg-[#03060f]/90 backdrop-blur-xl">
          <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between">
            {/* Logo */}
            <a href="/" className="flex items-center gap-3 group">
              <div className="relative w-8 h-8 flex items-center justify-center">
                <div className="absolute inset-0 bg-red-500/20 rounded-lg blur-sm group-hover:bg-red-500/30 transition-colors" />
                <svg className="relative w-5 h-5 text-red-500" viewBox="0 0 20 20" fill="currentColor">
                  <path fillRule="evenodd" d="M10 1.944A11.954 11.954 0 012.166 5C2.056 5.649 2 6.319 2 7c0 5.225 3.34 9.67 8 11.317C14.66 16.67 18 12.225 18 7c0-.682-.057-1.35-.166-2.001A11.954 11.954 0 0110 1.944zM11 14a1 1 0 11-2 0 1 1 0 012 0zm0-7a1 1 0 10-2 0v3a1 1 0 102 0V7z" clipRule="evenodd" />
                </svg>
              </div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-base tracking-tight text-white">Prompt Shield</span>
                <span className="text-[10px] font-medium text-red-400/80 bg-red-500/10 border border-red-500/20 px-1.5 py-0.5 rounded-full tracking-wider uppercase">v0.1</span>
              </div>
            </a>

            {/* Nav */}
            <nav className="flex items-center gap-1">
              <a
                href="/"
                className="px-3.5 py-2 rounded-lg text-sm text-gray-400 hover:text-white hover:bg-white/5 transition-all"
              >
                Scanner
              </a>
              <a
                href="/attacks"
                className="px-3.5 py-2 rounded-lg text-sm text-gray-400 hover:text-white hover:bg-white/5 transition-all"
              >
                Attack Library
              </a>
              <div className="w-px h-4 bg-[#1a2235] mx-2" />
              <a
                href="/"
                className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium text-white bg-red-600/90 hover:bg-red-600 border border-red-500/30 transition-all shadow-lg shadow-red-900/20"
              >
                <svg className="w-3.5 h-3.5" viewBox="0 0 16 16" fill="currentColor">
                  <path fillRule="evenodd" d="M8 2a.5.5 0 01.5.5v5h5a.5.5 0 010 1h-5v5a.5.5 0 01-1 0v-5h-5a.5.5 0 010-1h5v-5A.5.5 0 018 2z" clipRule="evenodd"/>
                </svg>
                Try Now
              </a>
            </nav>
          </div>
        </header>

        <main>{children}</main>

        <footer className="border-t border-[#1a2235] mt-20 py-10">
          <div className="max-w-6xl mx-auto px-6 flex flex-col sm:flex-row items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <svg className="w-4 h-4 text-red-500/60" viewBox="0 0 20 20" fill="currentColor">
                <path fillRule="evenodd" d="M10 1.944A11.954 11.954 0 012.166 5C2.056 5.649 2 6.319 2 7c0 5.225 3.34 9.67 8 11.317C14.66 16.67 18 12.225 18 7c0-.682-.057-1.35-.166-2.001A11.954 11.954 0 0110 1.944z" clipRule="evenodd" />
              </svg>
              <span className="text-sm text-gray-600 font-medium">Prompt Shield</span>
            </div>
            <p className="text-xs text-gray-700">
              Open source security tooling for production LLM applications &mdash; Apache 2.0
            </p>
          </div>
        </footer>
      </body>
    </html>
  );
}
