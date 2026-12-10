import { useState } from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileLock2,
  FolderLock,
  Image,
  LayoutDashboard,
  Lock,
  LogOut,
  Settings,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { useAppStore } from '@/stores/appStore';
import type { NavSection } from '@/types/vault';

interface NavItem {
  id: NavSection;
  label: string;
  icon: typeof LayoutDashboard;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'files', label: 'All Files', icon: FileLock2 },
  { id: 'photos', label: 'Photos', icon: Image },
  { id: 'folders', label: 'Folders', icon: FolderLock },
  { id: 'settings', label: 'Security Settings', icon: Settings },
  { id: 'aura', label: 'Aura Voice & AI', icon: Bot },
  { id: 'audit', label: 'Activity Log', icon: Activity },
];

export function Sidebar() {
  const {
    activeSection,
    sidebarCollapsed,
    displayName,
    emailMasked,
    isBusy,
    navigateTo,
    toggleSidebar,
    lockVault,
    logoutVault,
  } = useAppStore();
  const [confirmLogout, setConfirmLogout] = useState(false);

  return (
    <aside
      aria-label="Primary Vault Navigation"
      className={`relative z-20 flex h-screen shrink-0 flex-col border-r border-[rgba(99,102,241,0.18)] bg-[#080E1E]/95 backdrop-blur-xl transition-[width] duration-200 ease-out ${
        sidebarCollapsed ? 'w-[72px]' : 'w-[220px]'
      }`}
    >
      {/* Brand Crest */}
      <div className="flex h-16 items-center justify-between border-b border-slate-400/10 px-4">
        <div className="flex items-center gap-3 overflow-hidden">
          <div className="dt-icon-glow flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[#3B82F6] via-[#6366F1] to-[#7C3AED]">
            <ShieldCheck className="h-5 w-5 text-white" />
          </div>
          {!sidebarCollapsed && (
            <div className="min-w-0">
              <p className="font-heading truncate text-[15px] font-bold tracking-tight text-[#F8FAFC]">
                DrawTune Lock
              </p>
              <p className="truncate text-[11px] font-medium text-[#22D3EE]">
                Zero-Knowledge Vault
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 space-y-1.5 px-3 py-5">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => navigateTo(item.id)}
              title={sidebarCollapsed ? item.label : undefined}
              className={`group relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-[14px] font-medium transition-colors duration-150 ${
                isActive
                  ? 'text-[#F8FAFC]'
                  : 'text-[#94A3B8] hover:bg-[#121C36]/75 hover:text-[#CBD5E1]'
              }`}
            >
              {isActive && (
                <motion.span
                  layoutId="sidebar-active-pill"
                  transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
                  className="absolute inset-0 rounded-xl border border-[#3B82F6]/35 bg-[#121C36] shadow-[0_0_18px_rgba(59,130,246,0.16)]"
                />
              )}
              {isActive && (
                <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-gradient-to-b from-[#22D3EE] to-[#8B5CF6]" />
              )}
              <Icon
                className={`relative z-10 h-[18px] w-[18px] shrink-0 transition-colors ${
                  isActive
                    ? 'text-[#22D3EE] drop-shadow-[0_0_8px_rgba(34,211,238,0.55)]'
                    : 'text-[#94A3B8] group-hover:text-[#3B82F6]'
                }`}
              />
              {!sidebarCollapsed && (
                <span className="relative z-10 truncate">{item.label}</span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Controls: Account Badge + Lock Vault + Logout + Collapse */}
      <div className="space-y-2 border-t border-slate-400/10 p-3">
        {!sidebarCollapsed && displayName && (
          <div className="flex items-center gap-2.5 rounded-xl border border-slate-400/10 bg-[#0C1428]/80 px-3 py-2">
            <UserCheck className="h-4 w-4 shrink-0 text-[#22D3EE]" />
            <div className="min-w-0">
              <p className="truncate text-[12px] font-medium text-[#F8FAFC]">{displayName}</p>
              {emailMasked && (
                <p className="font-mono-tech truncate text-[10px] text-[#94A3B8]">
                  {emailMasked}
                </p>
              )}
            </div>
          </div>
        )}

        <button
          type="button"
          disabled={isBusy}
          onClick={() => void lockVault()}
          className="dt-btn-glass flex w-full items-center justify-center gap-2.5 rounded-xl px-3 py-2.5 text-[13px] font-medium disabled:opacity-60"
          title="Lock Vault Now (Ctrl+Shift+L)"
        >
          <Lock className="h-4 w-4 text-[#8B5CF6]" />
          {!sidebarCollapsed && <span>Lock Vault</span>}
        </button>

        {!confirmLogout ? (
          <button
            type="button"
            disabled={isBusy}
            onClick={() => setConfirmLogout(true)}
            aria-label="Logout session"
            className="flex w-full items-center justify-center gap-2 rounded-xl border border-slate-400/15 bg-[#060B18]/75 px-3 py-2 text-[12px] font-medium text-[#CBD5E1] transition-colors hover:border-[#EF4444]/40 hover:text-[#FCA5A5] disabled:opacity-60"
            title="Sign out of session (preserves vault)"
          >
            <LogOut className="h-3.5 w-3.5 text-[#94A3B8]" />
            {!sidebarCollapsed && <span>Logout</span>}
          </button>
        ) : (
          <div className="space-y-1.5 rounded-xl border border-[#EF4444]/35 bg-[#EF4444]/10 p-2">
            {!sidebarCollapsed && (
              <p className="text-[11px] text-[#FCA5A5]">
                Sign out? Your encrypted vault remains preserved.
              </p>
            )}
            <div className="flex gap-1.5">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => {
                  setConfirmLogout(false);
                  void logoutVault();
                }}
                aria-label="Confirm Logout"
                className="flex-1 rounded-lg border border-[#EF4444]/50 bg-[#EF4444]/25 px-2 py-1 text-[11px] font-semibold text-[#FCA5A5] hover:bg-[#EF4444]/35 disabled:opacity-60"
              >
                {sidebarCollapsed ? 'Out' : 'Confirm'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmLogout(false)}
                className="flex-1 rounded-lg border border-slate-400/20 bg-[#0C1428] px-2 py-1 text-[11px] text-[#CBD5E1] hover:bg-[#121C36]"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={toggleSidebar}
          aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          className="flex w-full items-center justify-center gap-2 rounded-lg py-1.5 text-[12px] font-medium text-[#94A3B8] transition-colors hover:bg-[#121C36] hover:text-[#F8FAFC]"
        >
          {sidebarCollapsed ? (
            <ChevronRight className="h-4 w-4" />
          ) : (
            <>
              <ChevronLeft className="h-4 w-4" />
              <span>Collapse Rail</span>
            </>
          )}
        </button>
      </div>
    </aside>
  );
}
