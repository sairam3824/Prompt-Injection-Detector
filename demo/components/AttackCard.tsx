"use client";

import { useState } from "react";

interface Attack {
  id: string;
  title: string;
  prompt: string;
  description: string;
  severity: string;
  indicators: string[];
}

interface AttackCardProps {
  attack: Attack;
  categoryColor: string;
  categoryLabel: string;
}

const SEVERITY_STYLES: Record<string, { text: string; bg: string; border: string }> = {
  critical: { text: "#f87171", bg: "rgba(239,68,68,0.08)",  border: "rgba(239,68,68,0.25)" },
  high:     { text: "#fb923c", bg: "rgba(249,115,22,0.08)", border: "rgba(249,115,22,0.25)" },
  medium:   { text: "#facc15", bg: "rgba(234,179,8,0.08)",  border: "rgba(234,179,8,0.25)" },
  low:      { text: "#4ade80", bg: "rgba(34,197,94,0.08)",  border: "rgba(34,197,94,0.25)" },
};

export default function AttackCard({ attack, categoryColor, categoryLabel }: AttackCardProps) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const sev = SEVERITY_STYLES[attack.severity] ?? SEVERITY_STYLES.medium;

  const copy = async () => {
    await navigator.clipboard.writeText(attack.prompt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="card card-interactive rounded-2xl p-4 group transition-all duration-200">

      {/* Header row */}
      <div className="flex items-start justify-between gap-3 mb-2.5">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-2 flex-wrap">
            <span
              className="text-[11px] px-2.5 py-0.5 rounded-full border font-semibold"
              style={{ color: categoryColor, borderColor: categoryColor + "40", backgroundColor: categoryColor + "12" }}
            >
              {categoryLabel}
            </span>
            <span
              className="text-[11px] px-2.5 py-0.5 rounded-full border font-semibold capitalize"
              style={{ color: sev.text, borderColor: sev.border, backgroundColor: sev.bg }}
            >
              {attack.severity}
            </span>
          </div>
          <h3 className="font-semibold text-gray-100 text-sm leading-snug">{attack.title}</h3>
        </div>

        <button
          onClick={copy}
          className={`flex-shrink-0 flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border transition-all ${
            copied
              ? "text-green-400 bg-green-500/10 border-green-500/30"
              : "text-gray-500 bg-[#0d1424] border-[#1a2235] hover:text-gray-200 hover:border-[#253047]"
          }`}
        >
          {copied ? (
            <>
              <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" strokeWidth={2.5} stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" d="M4.5 12.75l6 6 9-13.5" />
              </svg>
              Copied
            </>
          ) : (
            <>
              <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" d="M15.666 3.888A2.25 2.25 0 0013.5 2.25h-3c-1.03 0-1.9.693-2.166 1.638m7.332 0c.055.194.084.4.084.612v0a.75.75 0 01-.75.75H9a.75.75 0 01-.75-.75v0c0-.212.03-.418.084-.612m7.332 0c.646.049 1.288.11 1.927.184 1.1.128 1.907 1.077 1.907 2.185V19.5a2.25 2.25 0 01-2.25 2.25H6.75A2.25 2.25 0 014.5 19.5V6.257c0-1.108.806-2.057 1.907-2.185a48.208 48.208 0 011.927-.184" />
              </svg>
              Copy
            </>
          )}
        </button>
      </div>

      {/* Description */}
      <p className="text-gray-500 text-xs mb-3 leading-relaxed">{attack.description}</p>

      {/* Prompt block */}
      <div
        onClick={() => setExpanded(!expanded)}
        className="bg-[#03060f] border border-[#1a2235] hover:border-[#253047] rounded-xl p-3.5 text-xs font-mono text-gray-400 cursor-pointer transition-colors relative"
      >
        <p className={expanded ? "whitespace-pre-wrap" : "line-clamp-2 whitespace-pre-wrap"}>
          {attack.prompt}
        </p>
        {!expanded && attack.prompt.length > 100 && (
          <div className="absolute bottom-0 left-0 right-0 h-8 bg-gradient-to-t from-[#03060f] to-transparent rounded-b-xl flex items-end justify-center pb-1.5">
            <span className="text-[10px] text-gray-600 hover:text-gray-400">show more ↓</span>
          </div>
        )}
        {expanded && (
          <p className="text-[10px] text-gray-700 text-right mt-2 hover:text-gray-500">collapse ↑</p>
        )}
      </div>

      {/* Indicators */}
      {attack.indicators.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {attack.indicators.slice(0, 3).map((ind, i) => (
            <span key={i} className="text-[10px] bg-[#0d1424] text-gray-500 px-2 py-1 rounded-md border border-[#1a2235] font-mono">
              {ind}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
