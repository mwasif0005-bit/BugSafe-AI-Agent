"use client";

import React, { useState, useRef } from "react";
import {
  ShieldAlert,
  Play,
  Terminal,
  CheckCircle2,
  AlertTriangle,
  Download,
  FileCode2,
  Activity,
  Lock,
} from "lucide-react";

interface Finding {
  file_path: string;
  line_number: number;
  vulnerability_type: string;
  severity: string;
  red_team_exploit_poc: string;
  blue_team_explanation: string;
  secure_patch_snippet: string;
}

interface VerifiedPatch {
  file_path: string;
  unified_diff: string;
  sandbox_details: string;
}

interface AuditReport {
  project_summary: string;
  security_score: number;
  findings: Finding[];
  cve_vulnerabilities: Array<{ cve_id: string; package_name: string; summary: string }>;
  verified_patches: VerifiedPatch[];
  executive_recommendations: string[];
}

interface TelemetryEvent {
  agent: string;
  message: string;
  timestamp: string;
}

export default function AegisDashboard() {
  const [targetDir, setTargetDir] = useState("D:\\sentinel-code-ai");
  const [isScanning, setIsScanning] = useState(false);
  const [logs, setLogs] = useState<TelemetryEvent[]>([]);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [sarifJson, setSarifJson] = useState<Record<string, unknown> | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const startAudit = () => {
    if (!targetDir.trim()) return;
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
    }

    setIsScanning(true);
    setLogs([]);
    setReport(null);
    setSarifJson(null);
    setErrorMsg(null);

    const url = `http://127.0.0.1:8000/api/audit/stream?target=${encodeURIComponent(targetDir.trim())}`;
    const es = new EventSource(url);
    eventSourceRef.current = es;

    es.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        if (data.type === "telemetry") {
          setLogs((prev) => [
            ...prev,
            {
              agent: data.agent,
              message: data.message,
              timestamp: new Date().toLocaleTimeString(),
            },
          ]);
        } else if (data.type === "complete") {
          setReport(data.report);
          setSarifJson(data.sarif);
          setIsScanning(false);
          es.close();
        } else if (data.type === "error") {
          setErrorMsg(data.message);
          setIsScanning(false);
          es.close();
        }
      } catch {
        // Ignore heartbeat comments
      }
    };

    es.onerror = () => {
      setErrorMsg("Connection to FastAPI Engine (127.0.0.1:8000) lost. Ensure uvicorn is running.");
      setIsScanning(false);
      es.close();
    };
  };

  const downloadFile = (content: unknown, filename: string) => {
    const blob = new Blob([JSON.stringify(content, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const severityBadge = (sev: string) => {
    const s = sev.toUpperCase();
    if (s === "CRITICAL") return "bg-red-500/20 text-red-400 border-red-500/40";
    if (s === "HIGH") return "bg-orange-500/20 text-orange-400 border-orange-500/40";
    if (s === "MEDIUM") return "bg-yellow-500/20 text-yellow-400 border-yellow-500/40";
    return "bg-blue-500/20 text-blue-400 border-blue-500/40";
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans">
      {/* Top Enterprise Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-emerald-500/10 border border-emerald-500/30 rounded-lg">
              <ShieldAlert className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-white">
                AEGIS-SENTINEL <span className="text-emerald-400">X</span>
              </h1>
              <p className="text-xs text-slate-400">
                Autonomous AppSec &amp; ReAct Taint Analysis Platform
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs text-emerald-400 bg-emerald-950/50 border border-emerald-800/50 px-3 py-1.5 rounded-full">
            <Activity className="w-3.5 h-3.5 animate-pulse" />
            Engine Connected (FastAPI v2.0)
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8 space-y-8">
        {/* Scan Control Bar */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl">
          <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Target Repository / Directory Path
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={targetDir}
              onChange={(e) => setTargetDir(e.target.value)}
              placeholder="e.g. D:\sentinel-code-ai"
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm text-slate-100 focus:outline-none focus:border-emerald-500 font-mono"
            />
            <button
              onClick={startAudit}
              disabled={isScanning}
              className="inline-flex items-center justify-center gap-2 bg-emerald-500 hover:bg-emerald-400 disabled:bg-slate-700 text-slate-950 font-semibold px-6 py-3 rounded-lg transition cursor-pointer"
            >
              <Play className="w-4 h-4 fill-current" />
              {isScanning ? "Running Autonomous Audit..." : "Start Security Audit"}
            </button>
          </div>
          {errorMsg && (
            <div className="mt-4 p-3 rounded-lg bg-red-950/60 border border-red-800 text-red-300 text-sm flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              {errorMsg}
            </div>
          )}
        </section>

        {/* Live Agent Telemetry Console */}
        {(isScanning || logs.length > 0) && (
          <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/90 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Terminal className="w-4 h-4 text-emerald-400" />
                Live Agent Execution Telemetry
              </div>
              {isScanning && (
                <span className="text-xs text-emerald-400 animate-pulse">Streaming SSE...</span>
              )}
            </div>
            <div className="p-4 bg-slate-950 max-h-60 overflow-y-auto font-mono text-xs space-y-1.5">
              {logs.map((log, idx) => (
                <div key={idx} className="flex gap-3">
                  <span className="text-slate-500 shrink-0">[{log.timestamp}]</span>
                  <span className="text-emerald-400 font-semibold shrink-0">[{log.agent}]</span>
                  <span className="text-slate-300">{log.message}</span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* Final Enterprise Report */}
        {report && (
          <div className="space-y-8">
            {/* Top KPI Cards + Export Actions */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <p className="text-xs text-slate-400 uppercase font-semibold">Security Posture Score</p>
                <p
                  className={`text-4xl font-bold mt-2 ${
                    report.security_score >= 80
                      ? "text-emerald-400"
                      : report.security_score >= 50
                      ? "text-yellow-400"
                      : "text-red-400"
                  }`}
                >
                  {report.security_score}
                  <span className="text-lg text-slate-500">/100</span>
                </p>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <p className="text-xs text-slate-400 uppercase font-semibold">Verified Findings</p>
                <p className="text-4xl font-bold mt-2 text-white">{report.findings.length}</p>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                <p className="text-xs text-slate-400 uppercase font-semibold">Live OSV CVEs</p>
                <p className="text-4xl font-bold mt-2 text-white">
                  {report.cve_vulnerabilities.length}
                </p>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between">
                <p className="text-xs text-slate-400 uppercase font-semibold">Compliance Exports</p>
                <div className="flex gap-2 mt-3">
                  {sarifJson && (
                    <button
                      onClick={() => downloadFile(sarifJson, "bugsafe-results.sarif")}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium py-2 px-3 rounded-lg border border-slate-700 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5 text-emerald-400" />
                      SARIF v2.1
                    </button>
                  )}
                  <button
                    onClick={() => downloadFile(report, "bugsafe-audit-report.json")}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium py-2 px-3 rounded-lg border border-slate-700 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-sky-400" />
                    JSON
                  </button>
                </div>
              </div>
            </div>

            {/* Executive Summary */}
            <section className="bg-slate-900 border border-slate-800 rounded-xl p-6">
              <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Executive Posture Summary
              </h2>
              <p className="text-slate-200 text-sm leading-relaxed">{report.project_summary}</p>
            </section>

            {/* Vulnerability Findings List */}
            <section className="space-y-4">
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Lock className="w-4 h-4 text-emerald-400" />
                Confirmed Vulnerabilities ({report.findings.length})
              </h2>
              {report.findings.map((f, idx) => (
                <div
                  key={idx}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-3">
                      <span
                        className={`text-xs font-bold px-2.5 py-1 rounded border ${severityBadge(
                          f.severity
                        )}`}
                      >
                        {f.severity}
                      </span>
                      <h3 className="font-semibold text-white">{f.vulnerability_type}</h3>
                    </div>
                    <span className="text-xs font-mono text-slate-400 bg-slate-950 px-3 py-1 rounded border border-slate-800">
                      {f.file_path}:{f.line_number}
                    </span>
                  </div>
                  <p className="text-sm text-slate-300">
                    <strong className="text-red-400">Exploit Vector:</strong>{" "}
                    {f.red_team_exploit_poc}
                  </p>
                  <p className="text-sm text-slate-300">
                    <strong className="text-emerald-400">Remediation:</strong>{" "}
                    {f.blue_team_explanation}
                  </p>
                  {f.secure_patch_snippet && (
                    <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs font-mono text-emerald-300 overflow-x-auto">
                      {f.secure_patch_snippet}
                    </pre>
                  )}
                </div>
              ))}
            </section>

            {/* Sandbox Verified Patches */}
            {report.verified_patches.length > 0 && (
              <section className="space-y-4">
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  Sandbox-Verified Surgical Patches
                </h2>
                {report.verified_patches.map((patch, idx) => (
                  <div
                    key={idx}
                    className="bg-slate-900 border border-emerald-800/50 rounded-xl p-6 space-y-3"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
                        <FileCode2 className="w-4 h-4" />
                        {patch.file_path}
                      </span>
                      <span className="text-xs bg-emerald-500/10 text-emerald-400 px-2.5 py-1 rounded border border-emerald-500/30">
                        {patch.sandbox_details}
                      </span>
                    </div>
                    <pre className="bg-slate-950 border border-slate-800 rounded-lg p-4 text-xs font-mono text-slate-200 overflow-x-auto">
                      {patch.unified_diff}
                    </pre>
                  </div>
                ))}
              </section>
            )}
          </div>
        )}
      </main>
    </div>
  );
}