import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useEffect, useId, useRef, useState } from 'react';
import type { MouseEvent } from 'react';
import { Box, Shield, History, RefreshCw, ClipboardCheck, Bot, FileOutput, MessageCircle, Settings, Check, Menu } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import ProjectVariantSelector from './ProjectVariantSelector';
import type { ApplySelection } from './ProjectVariantSelector';
import type { FrontendScope } from '../handlers/config';
import { ROUTES } from '../routes';
import VersionDisplay from './VersionDisplay';
import { useUnsavedGuard } from '../hooks/useUnsavedGuard';

const bgColor = 'bg-cyan-800 text-neutral-50';
const bgHoverColor = 'hover:bg-cyan-700';
// Active items sit on the darker nav tone with an accent underline.
const bgActiveColor = 'bg-cyan-900 shadow-[inset_0_-2px_0_0_#56b0c9]';
const focusRing = 'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sfl-light';

type Props = {
  defaultProject?: { id: string; name: string } | null;
  defaultVariant?: { id: string; name: string } | null;
  defaultScope?: FrontendScope | null;
  includeOutdated?: boolean;
  loadingScope?: boolean;
  onApply: ApplySelection;
  trackedScanCount?: number;
  finishedScanCount?: number;
  activeScanCount?: number;
  onOpenOperationQueue?: () => void;
  isAgentOpen: boolean;
  onToggleAgent: () => void;
};

function navLiClass({ isActive }: { isActive: boolean }) {
  return ['flex h-full transition-colors', focusRing, bgHoverColor, isActive && bgActiveColor].filter(Boolean).join(' ');
}

function menuLinkClass({ isActive }: { isActive: boolean }) {
  return [
    'flex items-center gap-2.5 px-4 py-2.5 text-[14px] font-semibold transition-colors',
    focusRing, bgHoverColor, isActive && 'bg-cyan-900 shadow-[inset_3px_0_0_0_#56b0c9]',
  ].filter(Boolean).join(' ');
}

const NAV_ITEMS: { to: string; label: string; icon: LucideIcon }[] = [
  { to: ROUTES.packages, label: 'SBOM', icon: Box },
  { to: ROUTES.vulnerabilities, label: 'Vulnerabilities', icon: Shield },
  { to: ROUTES.scans, label: 'Scans', icon: History },
  { to: ROUTES.refresh, label: 'Refresh', icon: RefreshCw },
  { to: ROUTES.review, label: 'Review', icon: ClipboardCheck },
  { to: ROUTES.ai, label: 'AI', icon: Bot },
  { to: ROUTES.exports, label: 'Export', icon: FileOutput },
];

// Browser Back is not intercepted: BrowserRouter offers no blocker (no data router).
function useGuardedNavigation() {
  const { hasGuard, confirmLeave } = useUnsavedGuard();
  const navigate = useNavigate();
  const location = useLocation();
  return (to: string) => (event: MouseEvent<HTMLAnchorElement>) => {
    if (!hasGuard || to === location.pathname) return;
    // Modified and non-primary clicks open a new tab or window; this page stays.
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    void confirmLeave().then(proceed => { if (proceed) navigate(to); });
  };
}

// Below the breakpoint the page links collapse into this dropdown. Any location change
// (including Back/Forward) closes it; a guarded link keeps it open behind the
// unsaved-changes prompt until the leave is confirmed.
function PageMenu({ guardedClick }: Readonly<{ guardedClick: ReturnType<typeof useGuardedNavigation> }>) {
  const location = useLocation();
  const [isOpen, setIsOpen] = useState(false);
  const [seenKey, setSeenKey] = useState(location.key);
  if (seenKey !== location.key) {
    setSeenKey(location.key);
    setIsOpen(false);
  }
  const listId = useId();
  const containerRef = useRef<HTMLLIElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handlePointerDown = (event: PointerEvent) => {
      if (!containerRef.current?.contains(event.target as Node)) setIsOpen(false);
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      setIsOpen(false);
      buttonRef.current?.focus();
    };
    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  return (
    <li ref={containerRef} className="relative min-[1400px]:hidden">
      <button
        ref={buttonRef}
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        aria-label="Menu"
        aria-expanded={isOpen}
        aria-controls={listId}
        className={`flex h-full items-center gap-2 px-3 text-[14px] font-semibold transition-colors sm:px-4 ${focusRing} ${bgHoverColor} ${isOpen ? bgActiveColor : ''}`}
      >
        <Menu aria-hidden="true" size={18} strokeWidth={2} />
        <span className="hidden sm:inline">Menu</span>
      </button>
      {isOpen && (
        <ul id={listId} className={`absolute left-0 top-full z-[60] min-w-[220px] overflow-hidden rounded-b-[10px] border border-t-0 border-white/10 py-1 shadow-[0_18px_40px_rgba(0,0,0,0.35)] ${bgColor}`}>
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <li key={to}>
              <NavLink to={to} onClick={guardedClick(to)} className={menuLinkClass}>
                <Icon aria-hidden="true" size={16} strokeWidth={2} />
                {label}
              </NavLink>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

function NavigationBar({ defaultProject, defaultVariant, defaultScope, includeOutdated, loadingScope, onApply, trackedScanCount = 0, finishedScanCount = 0, activeScanCount = 0, onOpenOperationQueue, isAgentOpen, onToggleAgent }: Readonly<Props>) {
  const guardedClick = useGuardedNavigation();
  return (
  <nav aria-label="Main navigation" className={`flex h-[56px] shrink-0 font-sans ${bgColor}`}>
    <ul className="flex min-w-0 flex-1 flex-row items-stretch [&>li]:shrink-0">
      {/* === VulnScout (Logo + text) === */}
      <li className="border-r border-white/10">
        <NavLink
          to={ROUTES.metrics}
          onClick={guardedClick(ROUTES.metrics)}
          end
          className={navLiClass}
        >
          <span className="flex h-full items-center gap-2.5 px-3 sm:px-4">
            <img
              src="/vulnscout_logo.png"
              alt="VulnScout Logo"
              className="h-7 w-7"
            />
            <span className="hidden flex-col items-start gap-0.5 leading-none sm:flex">
              <span className="text-[15px] font-bold tracking-tight">VulnScout</span>
              <VersionDisplay inline showName={false} />
            </span>
          </span>
        </NavLink>
      </li>

      <PageMenu guardedClick={guardedClick} />

      {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
        <li key={to} className="hidden min-[1400px]:block">
          <NavLink to={to} onClick={guardedClick(to)} className={navLiClass}>
            <span className="flex h-full items-center gap-2 px-3.5 text-[14px] font-semibold xl:px-4">
              <Icon aria-hidden="true" size={16} strokeWidth={2} />
              {label}
            </span>
          </NavLink>
        </li>
      ))}

      {/* Spacer */}
      <li className="grow"></li>

      {trackedScanCount > 0 && (
        <li className="flex items-stretch">
          <button
            type="button"
            onClick={onOpenOperationQueue}
            title={activeScanCount > 0 ? `${activeScanCount} operation${activeScanCount === 1 ? '' : 's'} in progress` : 'Open operation queue'}
            aria-label={`Open operation queue, ${finishedScanCount} of ${trackedScanCount} finished`}
            className={`flex h-full items-center gap-1.5 px-2.5 transition-colors sm:gap-2.5 sm:px-4 ${focusRing} ${bgHoverColor}`}
          >
            {activeScanCount > 0
              ? <RefreshCw aria-hidden="true" size={16} strokeWidth={2} className="animate-spin text-cyan-200" />
              : <Check aria-hidden="true" size={16} strokeWidth={2} className="text-green-300" />}
            <span aria-hidden="true" className="text-[12px] font-semibold tabular-nums sm:hidden">{finishedScanCount}/{trackedScanCount}</span>
            <span className="hidden flex-col items-start gap-1 leading-none sm:flex">
              <span className="text-[13px] font-semibold">Operation queue</span>
              <span className="flex items-center gap-2">
                <span aria-hidden="true" className="h-1 w-10 overflow-hidden rounded-full bg-white/20">
                  <span className="block h-full rounded-full bg-sfl-light" style={{ width: `${trackedScanCount ? (finishedScanCount / trackedScanCount) * 100 : 0}%` }} />
                </span>
                <span className="text-[11px] font-normal tabular-nums opacity-80">{finishedScanCount} / {trackedScanCount} finished</span>
              </span>
            </span>
          </button>
        </li>
      )}

      <li className="flex items-stretch">
        <button type="button" onClick={onToggleAgent} aria-label="Agent chat" aria-expanded={isAgentOpen} aria-controls="agent-panel" title="Agent chat" className={`flex h-full items-center gap-2 px-3 text-[14px] font-semibold transition-colors sm:px-4 ${focusRing} ${bgHoverColor} ${isAgentOpen ? bgActiveColor : ''}`}>
          <MessageCircle aria-hidden="true" size={16} strokeWidth={2} /> <span className="hidden sm:inline">Agent</span>
        </button>
      </li>

      {/* === Project / Variant Selector === */}
      <li className="flex min-w-0 !shrink items-center px-1.5 sm:px-2">
        <ProjectVariantSelector
          defaultProject={defaultProject}
          defaultVariant={defaultVariant}
          defaultScope={defaultScope}
          includeOutdated={includeOutdated}
          loading={loadingScope}
          onApply={onApply}
        />
      </li>

      {/* === Settings === */}
      <li>
        <NavLink to={ROUTES.settings} onClick={guardedClick(ROUTES.settings)} className={navLiClass} aria-label="Settings">
          <span className="flex h-full items-center px-3 sm:px-4">
            <Settings aria-hidden="true" size={17} strokeWidth={2} />
          </span>
        </NavLink>
      </li>

    </ul>
  </nav>
  );
}

export default NavigationBar;
