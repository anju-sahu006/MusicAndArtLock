import { useState } from 'react';
import { Activity, ArrowRight, ShieldCheck } from 'lucide-react';
import { useAppStore } from '@/stores/appStore';

export function AuditLogView() {
  const { auditLogs, navigateTo } = useAppStore();
  const [statusFilter, setStatusFilter] = useState<'all' | 'verified' | 'step-up' | 'blocked'>('all');

  const filtered =
    statusFilter === 'all'
      ? auditLogs
      : auditLogs.filter((entry) => entry.status === statusFilter);

  return (
    <section aria-label="Security Activity & Audit Log" className="space-y-5 px-6 py-4 pb-24">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="font-heading text-[24px] font-semibold tracking-[-0.015em] text-[#F8FAFC]">
            Security Activity &amp; Audit Log
          </h1>
          <p className="mt-1 text-[14px] text-[#CBD5E1]">
            Backend-confirmed authentication, encryption, and recovery events stored locally.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Filter audit events">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'verified', label: 'Verified' },
              { id: 'step-up', label: 'Step-Up' },
              { id: 'blocked', label: 'Blocked' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setStatusFilter(f.id)}
              className={`rounded-xl border px-3 py-1.5 text-[12px] font-medium transition-colors ${
                statusFilter === f.id
                  ? 'border-[#22D3EE] bg-[#121C36] text-[#22D3EE]'
                  : 'border-slate-400/15 bg-[#060B18]/70 text-[#94A3B8] hover:text-[#F8FAFC]'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      <div className="dt-card space-y-3 rounded-2xl p-6">
        {filtered.map((entry) => (
          <div
            key={entry.id}
            className="flex items-center justify-between gap-4 rounded-xl border border-slate-400/10 bg-[#060B18]/70 px-4 py-3"
          >
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#121C36] text-[#22D3EE]">
                {entry.status === 'verified' ? (
                  <ShieldCheck className="h-4 w-4 text-[#10B981]" />
                ) : (
                  <Activity className="h-4 w-4 text-[#F59E0B]" />
                )}
              </div>
              <div className="min-w-0">
                <p className="truncate text-[14px] font-medium text-[#F8FAFC]">
                  {entry.eventType}
                </p>
                <p className="truncate text-[12px] text-[#94A3B8]">
                  {entry.authMethod}
                  {entry.confidenceScore !== null && (
                    <span className="font-mono-tech ml-2 text-[#22D3EE]">
                      {Math.round(entry.confidenceScore * 100)}%
                    </span>
                  )}
                </p>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-3">
              <span
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize ${
                  entry.status === 'verified'
                    ? 'bg-[#10B981]/15 text-[#10B981]'
                    : entry.status === 'step-up'
                      ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                      : 'bg-[#EF4444]/15 text-[#FCA5A5]'
                }`}
              >
                {entry.status}
              </span>
              <span className="font-mono-tech text-[12px] text-[#94A3B8]">
                {entry.timestamp}
              </span>
            </div>
          </div>
        ))}

        {filtered.length === 0 && (
          <div className="flex flex-col items-center justify-center gap-3 py-8 text-center">
            <p className="text-[13px] text-[#94A3B8]">
              No backend-confirmed audit events match this filter yet.
            </p>
            <button
              type="button"
              onClick={() => navigateTo('dashboard')}
              className="dt-btn-glass inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-[12px] font-medium"
            >
              <span>Return to Dashboard</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
