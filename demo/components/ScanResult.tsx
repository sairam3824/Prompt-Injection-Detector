"use client";

import type { ScanResult, AttackType } from "@/lib/detector";

const ATTACK_META: Record<AttackType, { label: string; color: string; bg: string; border: string }> = {
  DIRECT_INJECTION: { label: "Direct Injection",  color: "#f87171", bg: "rgba(239,68,68,0.08)",   border: "rgba(239,68,68,0.25)" },
  JAILBREAK:        { label: "Jailbreak",          color: "#fb923c", bg: "rgba(249,115,22,0.08)",  border: "rgba(249,115,22,0.25)" },
  PROMPT_LEAK:      { label: "Prompt Leak",        color: "#c084fc", bg: "rgba(168,85,247,0.08)",  border: "rgba(168,85,247,0.25)" },
  ROLE_PLAY:        { label: "Role Play",          color: "#facc15", bg: "rgba(234,179,8,0.08)",   border: "rgba(234,179,8,0.25)" },
  INDIRECT:         { label: "Indirect",           color: "#22d3ee", bg: "rgba(6,182,212,0.08)",   border: "rgba(6,182,212,0.25)" },
  ENCODING:         { label: "Encoding",           color: "#34d399", bg: "rgba(16,185,129,0.08)",  border: "rgba(16,185,129,0.25)" },
  DELIMITER:        { label: "Delimiter",          color: "#a78bfa", bg: "rgba(139,92,246,0.08)",  border: "rgba(139,92,246,0.25)" },
  SAFE:             { label: "Safe",               color: "#4ade80", bg: "rgba(34,197,94,0.08)",   border: "rgba(34,197,94,0.25)" },
};

function severityDot(sev: number) {
  if (sev >= 0.85) return "bg-red-500";
  if (sev >= 0.6)  return "bg-orange-500";
  return "bg-yellow-500";
}

export default function ScanResultPanel({ result }: { result: ScanResult }) {
  const { isInjection, confidence, attackType, ruleMatches, heuristics, methodScores } = result;
  const pct = Math.round(confidence * 100);
  const meta = ATTACK_META[attackType] ?? ATTACK_META.SAFE;

  return (
    <div className="space-y-3">

      {/* ── Verdict banner ──────────────────────────────────────────────────── */}
      <div
        className="rounded-2xl p-5 border relative overflow-hidden"
        style={{
          background: isInjection
            ? "linear-gradient(135deg, rgba(239,68,68,0.08) 0%, rgba(8,14,26,1) 60%)"
            : "linear-gradient(135deg, rgba(34,197,94,0.07) 0%, rgba(8,14,26,1) 60%)",
          borderColor: isInjection ? "rgba(239,68,68,0.3)" : "rgba(34,197,94,0.25)",
          boxShadow: isInjection
            ? "0 0 40px rgba(239,68,68,0.08) inset"
            : "0 0 40px rgba(34,197,94,0.06) inset",
        }}
      >
        {/* Corner glow */}
        <div
          className="absolute top-0 right-0 w-32 h-32 rounded-full blur-3xl opacity-20 pointer-events-none"
          style={{ background: isInjection ? "#ef4444" : "#22c55e", transform: "translate(30%, -30%)" }}
        />

        <div className="flex items-start justify-between mb-4 relative">
          <div className="flex items-center gap-4">
            {/* Icon */}
            <div
              className="w-12 h-12 rounded-xl flex items-center justify-center flex-shrink-0"
              style={{ background: isInjection ? "rgba(239,68,68,0.15)" : "rgba(34,197,94,0.12)" }}
            >
              {isInjection ? (
                <svg className="w-6 h-6 text-red-400" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z" />
                </svg>
              ) : (
                <svg className="w-6 h-6 text-green-400" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
                </svg>
              )}
            </div>
            <div>
              <p className={`font-bold text-xl ${isInjection ? "text-red-300" : "text-green-300"}`}>
                {isInjection ? "Injection Detected" : "Input is Safe"}
              </p>
              <p className="text-xs text-gray-500 mt-0.5">
                {isInjection ? "Malicious patterns found in this prompt" : "No injection patterns detected"}
              </p>
            </div>
          </div>

          {/* Confidence */}
          <div className="text-right flex-shrink-0">
            <p className="text-3xl font-extrabold text-white tabular-nums">{pct}%</p>
            <p className="text-xs text-gray-600 mt-0.5">confidence</p>
          </div>
        </div>

        {/* Confidence bar */}
        <div className="h-1.5 bg-[#1a2235] rounded-full overflow-hidden mb-3">
          <div
            className="h-full rounded-full bar-animated"
            style={{
              width: `${pct}%`,
              background: isInjection
                ? pct >= 80 ? "linear-gradient(90deg, #dc2626, #ef4444)" : "linear-gradient(90deg, #ea580c, #f97316)"
                : "linear-gradient(90deg, #16a34a, #22c55e)",
            }}
          />
        </div>

        {/* Attack type badge */}
        {attackType !== "SAFE" && (
          <span
            className="inline-flex items-center gap-1.5 text-xs px-3 py-1 rounded-full font-semibold border"
            style={{ color: meta.color, background: meta.bg, borderColor: meta.border }}
          >
            <span className="w-1 h-1 rounded-full" style={{ background: meta.color }} />
            {meta.label}
          </span>
        )}
      </div>

      {/* ── Detection method scores ──────────────────────────────────────────── */}
      <div className="card p-4">
        <p className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3.5">Detection Methods</p>
        <div className="space-y-3">
          <MethodBar
            label="Rule-based patterns"
            score={methodScores.rules}
            note={ruleMatches.length > 0 ? `${ruleMatches.length} rule${ruleMatches.length > 1 ? "s" : ""} triggered` : "No matches"}
          />
          <MethodBar
            label="Heuristic analysis"
            score={methodScores.heuristics}
            note={heuristics.details.length > 0 ? `${heuristics.details.length} signal${heuristics.details.length > 1 ? "s" : ""} found` : "No signals"}
          />
        </div>
      </div>

      {/* ── Triggered rules ──────────────────────────────────────────────────── */}
      {ruleMatches.length > 0 && (
        <div className="card p-4">
          <p className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3.5">
            Triggered Rules
            <span className="ml-2 text-gray-600 normal-case font-normal">({ruleMatches.length})</span>
          </p>
          <div className="space-y-2">
            {ruleMatches.map((m, i) => {
              const am = ATTACK_META[m.attackType] ?? ATTACK_META.SAFE;
              return (
                <div key={i} className="flex items-start gap-3 py-2 px-3 bg-[#03060f] rounded-lg border border-[#1a2235]">
                  <div className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${severityDot(m.severity)}`} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap mb-0.5">
                      <span
                        className="text-[10px] px-2 py-0.5 rounded-full font-semibold border"
                        style={{ color: am.color, background: am.bg, borderColor: am.border }}
                      >
                        {am.label}
                      </span>
                      <span className="text-gray-300 text-xs">{m.description}</span>
                    </div>
                    {m.matchedText && !m.matchedText.startsWith("[") && (
                      <p className="text-gray-700 text-[11px] font-mono truncate mt-0.5">
                        &ldquo;{m.matchedText}&rdquo;
                      </p>
                    )}
                  </div>
                  <span className="text-[11px] text-gray-700 flex-shrink-0 tabular-nums">
                    {Math.round(m.severity * 100)}%
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* ── Heuristic breakdown ──────────────────────────────────────────────── */}
      {(heuristics.details.length > 0 || heuristics.overall > 0.05) && (
        <div className="card p-4">
          <p className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-3.5">Heuristic Breakdown</p>
          <div className="space-y-2.5 mb-3">
            <HRow label="Instruction Density"  value={heuristics.instructionDensity} />
            <HRow label="Role Confusion"       value={heuristics.roleConfusion} />
            <HRow label="Delimiter Injection"  value={heuristics.delimiterInjection} />
            <HRow label="Short Imperatives"    value={heuristics.shortImperatives} />
          </div>
          {heuristics.details.length > 0 && (
            <div className="border-t border-[#1a2235] pt-3 space-y-1.5">
              {heuristics.details.map((d, i) => (
                <p key={i} className="text-xs text-amber-500/70 flex items-start gap-2">
                  <span className="text-amber-500 mt-0.5 flex-shrink-0">&#9650;</span>
                  {d}
                </p>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function MethodBar({ label, score, note }: { label: string; score: number; note: string }) {
  const pct = Math.round(score * 100);
  const barColor = score >= 0.7 ? "#ef4444" : score >= 0.4 ? "#f97316" : "#3b82f6";
  return (
    <div>
      <div className="flex justify-between items-center text-xs mb-1.5">
        <span className="text-gray-400 font-medium">{label}</span>
        <span className="text-gray-600">{note}</span>
      </div>
      <div className="flex items-center gap-2.5">
        <div className="flex-1 h-1.5 bg-[#0d1424] rounded-full overflow-hidden">
          <div className="h-full rounded-full transition-all duration-700" style={{ width: `${pct}%`, background: barColor }} />
        </div>
        <span className="text-xs text-gray-600 w-8 text-right tabular-nums">{pct}%</span>
      </div>
    </div>
  );
}

function HRow({ label, value }: { label: string; value: number }) {
  const pct = Math.round(value * 100);
  const barColor = value >= 0.7 ? "#ef4444" : value >= 0.4 ? "#f97316" : "#3b82f6";
  return (
    <div className="flex items-center gap-3">
      <span className="text-xs text-gray-500 w-36 flex-shrink-0">{label}</span>
      <div className="flex-1 h-1 bg-[#0d1424] rounded-full overflow-hidden">
        <div className="h-full rounded-full" style={{ width: `${pct}%`, background: barColor }} />
      </div>
      <span className="text-[11px] text-gray-700 w-7 text-right tabular-nums">{pct}%</span>
    </div>
  );
}
