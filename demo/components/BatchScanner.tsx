"use client";

import { useState, useRef } from "react";

interface BatchEntry {
  index: number;
  text: string;
  isInjection: boolean;
  confidence: number;
  attackType: string;
  details: string;
}

export default function BatchScanner() {
  const [rows, setRows] = useState<BatchEntry[]>([]);
  const [scanning, setScanning] = useState(false);
  const [summary, setSummary] = useState<{ total: number; injections: number; safe: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const processCSV = async (text: string) => {
    const lines = text.trim().split("\n");
    const hasHeader = lines[0].toLowerCase().includes("text") || lines[0].toLowerCase().includes("prompt") || lines[0].toLowerCase().includes("input");
    const dataLines = hasHeader ? lines.slice(1) : lines;
    const texts = dataLines.map((line) => {
      if (line.startsWith('"')) {
        const end = line.indexOf('"', 1);
        return end > 0 ? line.slice(1, end) : line;
      }
      return line.split(",")[0];
    }).filter(Boolean);

    if (texts.length === 0) { setError("No prompts found. Make sure the file has text in the first column."); return; }
    if (texts.length > 500) { setError("Maximum 500 prompts per batch."); return; }

    setScanning(true); setError(null); setRows([]); setSummary(null);
    try {
      const res = await fetch("/api/batch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ texts }) });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      setRows(data.results);
      setSummary(data.summary);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed");
    } finally {
      setScanning(false);
    }
  };

  const handleFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = (ev) => processCSV(ev.target?.result as string);
    reader.readAsText(file);
  };

  const downloadResults = () => {
    if (!rows.length) return;
    const header = ["index", "text", "is_injection", "confidence", "attack_type", "details"];
    const csv = [header.join(","), ...rows.map((r) => [r.index, `"${r.text.replace(/"/g, '""')}"`, r.isInjection, r.confidence.toFixed(4), r.attackType, `"${r.details.replace(/"/g, '""')}"`].join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a"); a.href = url; a.download = "prompt-shield-results.csv"; a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Upload card */}
      <div className="card p-6">
        <div className="flex items-start justify-between mb-4">
          <div>
            <h2 className="font-semibold text-gray-100 text-base">Batch Scanner</h2>
            <p className="text-sm text-gray-500 mt-0.5">Upload a CSV — first column should contain prompt text. Max 500 rows.</p>
          </div>
        </div>

        <div
          className={`border-2 border-dashed rounded-2xl p-10 text-center cursor-pointer transition-all ${
            dragging
              ? "border-red-500/50 bg-red-500/5"
              : "border-[#1a2235] hover:border-[#253047] hover:bg-[#0d1424]"
          }`}
          onClick={() => fileRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault(); setDragging(false);
            const file = e.dataTransfer.files[0];
            if (file) handleFile(file);
          }}
        >
          <div className="flex flex-col items-center gap-3">
            <div className="w-12 h-12 bg-[#0d1424] border border-[#1a2235] rounded-xl flex items-center justify-center">
              <svg className="w-5 h-5 text-gray-500" fill="none" viewBox="0 0 24 24" strokeWidth={1.5} stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" d="M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5m-13.5-9L12 3m0 0l4.5 4.5M12 3v13.5" />
              </svg>
            </div>
            <div>
              <p className="text-gray-300 text-sm font-medium">Drop CSV here or click to browse</p>
              <p className="text-gray-600 text-xs mt-1">One prompt per row &bull; .csv or .txt</p>
            </div>
          </div>
          <input ref={fileRef} type="file" accept=".csv,.txt" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) handleFile(f); }} />
        </div>

        {scanning && (
          <div className="mt-4 flex items-center gap-3 text-sm text-gray-400">
            <div className="w-4 h-4 border-2 border-red-500/30 border-t-red-500 rounded-full animate-spin flex-shrink-0" />
            Scanning prompts...
          </div>
        )}
        {error && (
          <div className="mt-4 flex items-center gap-3 bg-red-500/8 border border-red-500/20 text-red-400 text-sm px-4 py-3 rounded-xl">
            <svg className="w-4 h-4 flex-shrink-0" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z" />
            </svg>
            {error}
          </div>
        )}
      </div>

      {/* Summary stats */}
      {summary && (
        <div className="grid grid-cols-3 gap-4">
          {[
            { label: "Total Scanned", value: summary.total,      color: "text-gray-200",  bg: "#080e1a",            border: "#1a2235" },
            { label: "Injections",    value: summary.injections, color: "text-red-400",   bg: "rgba(239,68,68,0.05)", border: "rgba(239,68,68,0.2)" },
            { label: "Safe",          value: summary.safe,       color: "text-green-400", bg: "rgba(34,197,94,0.05)", border: "rgba(34,197,94,0.2)" },
          ].map((s) => (
            <div key={s.label} className="rounded-2xl border p-5 text-center" style={{ background: s.bg, borderColor: s.border }}>
              <p className={`text-3xl font-extrabold ${s.color} tabular-nums`}>{s.value}</p>
              <p className="text-xs text-gray-600 mt-1.5">{s.label}</p>
            </div>
          ))}
        </div>
      )}

      {/* Results table */}
      {rows.length > 0 && (
        <div className="card overflow-hidden">
          <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#1a2235]">
            <p className="text-sm font-semibold text-gray-200">Results <span className="text-gray-600 font-normal">({rows.length})</span></p>
            <button
              onClick={downloadResults}
              className="flex items-center gap-1.5 text-xs text-gray-400 hover:text-white bg-[#0d1424] hover:bg-[#121d30] px-3 py-1.5 rounded-lg border border-[#1a2235] hover:border-[#253047] transition-all"
            >
              <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" d="M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3" />
              </svg>
              Download CSV
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-gray-600 border-b border-[#1a2235] bg-[#03060f]">
                  <th className="text-left px-5 py-3 font-medium w-8">#</th>
                  <th className="text-left px-5 py-3 font-medium">Prompt</th>
                  <th className="text-left px-5 py-3 font-medium w-24">Verdict</th>
                  <th className="text-left px-5 py-3 font-medium w-24">Score</th>
                  <th className="text-left px-5 py-3 font-medium w-36">Attack Type</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2235]/60">
                {rows.map((row) => (
                  <tr key={row.index} className="hover:bg-[#0d1424] transition-colors">
                    <td className="px-5 py-3 text-gray-700 tabular-nums">{row.index + 1}</td>
                    <td className="px-5 py-3 text-gray-400 max-w-xs truncate font-mono">{row.text}</td>
                    <td className="px-5 py-3">
                      <span className={`font-semibold text-[11px] ${row.isInjection ? "text-red-400" : "text-green-400"}`}>
                        {row.isInjection ? "INJECTION" : "SAFE"}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-gray-500 tabular-nums">{(row.confidence * 100).toFixed(0)}%</td>
                    <td className="px-5 py-3 text-gray-500">{row.attackType.replace(/_/g, " ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
