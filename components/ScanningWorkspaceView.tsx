'use client';

import React from 'react';
import {
  Shield,
  Terminal,
  CheckCircle2,
  Loader2,
  Code2,
  KeyRound,
  PackageSearch,
  Cpu,
  BrainCircuit,
} from 'lucide-react';
import { TerminalLogEntry } from '@/lib/types';

interface ScanningWorkspaceViewProps {
  projectName: string;
  totalFiles: number;
  totalLines: number;
  currentStep: number; // 1..5
  logs: TerminalLogEntry[];
  stepCounts: {
    sastCount: number;
    logicZeroDayCount: number;
    secretCount: number;
    depCount: number;
    triagedCount: number;
  };
}

export default function ScanningWorkspaceView({
  projectName,
  totalFiles,
  totalLines,
  currentStep,
  logs,
  stepCounts,
}: ScanningWorkspaceViewProps) {
  const steps = [
    {
      num: 1,
      title: 'Engine 1A — Pattern SAST',
      subtitle: 'Aturan Regex & AST (Setara Semgrep) · OWASP Top 10',
      icon: Code2,
      metric: `${stepCounts.sastCount} pola sintaksis`,
    },
    {
      num: 2,
      title: 'Engine 1B — Logic & Zero-Day',
      subtitle: 'Deteksi Heuristik Race Condition, TOCTOU, Mass Assignment & Proto Pollution',
      icon: BrainCircuit,
      metric: `${stepCounts.logicZeroDayCount} celah logika/0-day`,
    },
    {
      num: 3,
      title: 'Engine 2 — Secret Scanner',
      subtitle: 'Deteksi Kredensial Bocor (Setara Gitleaks Rules)',
      icon: KeyRound,
      metric: `${stepCounts.secretCount} rahasia bocor`,
    },
    {
      num: 4,
      title: 'Engine 3 — Dependency OSV',
      subtitle: 'Query Batch ke API Publik OSV.dev & Database CVE',
      icon: PackageSearch,
      metric: `${stepCounts.depCount} paket rentan`,
    },
    {
      num: 5,
      title: 'Engine 4 — AI Zero-Day Hunter',
      subtitle: 'Single-Batch AI Triage + Audit Semantik Celah Belum Ditemukan',
      icon: Cpu,
      metric: `${stepCounts.triagedCount} total tervalidasi`,
    },
  ];

  const progressPercent = Math.min(100, Math.round((currentStep / 5) * 100));

  return (
    <div className="max-w-[1380px] w-full min-w-0 mx-auto px-4 sm:px-6 py-10 space-y-8 overflow-x-hidden">
      {/* Header Progress */}
      <div className="bg-[#0B1528] border border-slate-800 rounded-2xl p-6 sm:p-8 space-y-6 min-w-0 overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 min-w-0">
          <div className="space-y-1 min-w-0 flex-1">
            <div className="text-xs font-mono text-[#00F0FF] break-words">
              HYBRID SAST + BUSINESS LOGIC &amp; ZERO-DAY AI HUNTER · IN-MEMORY SANDBOX
            </div>
            <h2 className="text-2xl font-bold text-white break-words">
              Memindai Proyek: <span className="font-mono text-[#00F0FF] break-all">{projectName}</span>
            </h2>
            <p className="text-xs text-slate-400 font-mono tabular-nums break-words">
              {totalFiles} file kode sumber · {totalLines.toLocaleString('id-ID')} baris kode
              dianalisis di memori browser
            </p>
          </div>

          <div className="text-right font-mono tabular-nums shrink-0">
            <div className="text-3xl font-bold text-[#00F0FF]">{progressPercent}%</div>
            <div className="text-xs text-slate-400">Langkah {Math.min(5, currentStep)} dari 5</div>
          </div>
        </div>

        {/* Progress Bar */}
        <div className="w-full h-2.5 bg-[#060D1A] rounded-full overflow-hidden border border-slate-800">
          <div
            className="h-full bg-gradient-to-r from-[#00F0FF] to-[#10B981] transition-all duration-300"
            style={{ width: `${progressPercent}%` }}
          />
        </div>

        {/* 5 Step Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5 min-w-0">
          {steps.map((step) => {
            const Icon = step.icon;
            const isCompleted = currentStep > step.num;
            const isCurrent = currentStep === step.num;

            return (
              <div
                key={step.num}
                className={`p-4 rounded-xl border transition-all flex flex-col justify-between min-w-0 overflow-hidden ${
                  isCurrent
                    ? 'bg-[#0E1E38] border-[#00F0FF] shadow-[0_0_20px_rgba(0,240,255,0.12)]'
                    : isCompleted
                    ? 'bg-[#09162B] border-[#10B981]/50'
                    : 'bg-[#060D1A]/60 border-slate-800/80 opacity-60'
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center justify-between mb-2.5 gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          isCurrent
                            ? 'text-[#00F0FF]'
                            : isCompleted
                            ? 'text-[#10B981]'
                            : 'text-slate-500'
                        }`}
                      />
                      <span className="text-[11px] font-mono text-slate-400 truncate">
                        TAHAP 0{step.num}
                      </span>
                    </div>
                    {isCompleted ? (
                      <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0" />
                    ) : isCurrent ? (
                      <Loader2 className="w-4 h-4 text-[#00F0FF] animate-spin shrink-0" />
                    ) : (
                      <Shield className="w-4 h-4 text-slate-600 shrink-0" />
                    )}
                  </div>

                  <h3 className="text-xs font-bold text-white mb-1 break-words">{step.title}</h3>
                  <p className="text-[11px] text-slate-400 leading-relaxed mb-3 whitespace-pre-line break-words">
                    {step.subtitle}
                  </p>
                </div>

                <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono tabular-nums">
                  <span className="text-slate-400">Hasil:</span>
                  <span
                    className={
                      isCompleted
                        ? 'text-[#10B981]'
                        : isCurrent
                        ? 'text-[#00F0FF]'
                        : 'text-slate-500'
                    }
                  >
                    {isCompleted ? step.metric : isCurrent ? 'Memproses...' : 'Menunggu'}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Interactive Terminal Output */}
      <div className="bg-[#050A14] border border-slate-800 rounded-2xl overflow-hidden min-w-0">
        <div className="px-5 py-3 bg-[#0B1528] border-b border-slate-800 flex items-center justify-between gap-3 min-w-0">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-300 min-w-0">
            <Terminal className="w-4 h-4 text-[#00F0FF] shrink-0" />
            <span className="truncate">
              nusashield-sast-cli — Real-Time Hybrid &amp; Zero-Day Audit Console
            </span>
          </div>
          <span className="text-xs font-mono text-slate-400 tabular-nums shrink-0">
            {logs.length} baris log terekam
          </span>
        </div>

        <div className="p-5 font-mono text-xs space-y-2 max-h-[380px] overflow-y-auto overflow-x-hidden min-w-0">
          {logs.map((log) => {
            const levelColor =
              log.level === 'error'
                ? 'text-rose-400'
                : log.level === 'warn'
                ? 'text-amber-300'
                : log.level === 'success'
                ? 'text-[#10B981]'
                : 'text-slate-300';

            return (
              <div
                key={log.id}
                className="flex flex-col sm:flex-row sm:items-start gap-1 sm:gap-3 leading-relaxed min-w-0"
              >
                <span className="text-slate-500 shrink-0 tabular-nums">[{log.timestamp}]</span>
                <span className="text-[#00F0FF] shrink-0 sm:w-44">[{log.engine}]</span>
                <span className={`${levelColor} min-w-0 flex-1 whitespace-pre-line break-words`}>
                  {log.message}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
