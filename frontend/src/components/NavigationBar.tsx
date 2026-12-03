import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import type { MouseEvent } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import type { IconDefinition } from '@fortawesome/fontawesome-svg-core';
import { faBox, faShieldHalved, faFileExport, faClockRotateLeft, faClipboardCheck, faGear, faRobot, faArrowsRotate, faCheck, faCommentDots } from '@fortawesome/free-solid-svg-icons';
import ProjectVariantSelector from './ProjectVariantSelector';
import type { ApplySelection } from './ProjectVariantSelector';
import type { FrontendScope } from '../handlers/config';
import { ROUTES } from '../routes';
import VersionDisplay from './VersionDisplay';
import { useUnsavedGuard } from '../hooks/useUnsavedGuard';

const greenTheme = true;
const bgColor = greenTheme ? 'bg-cyan-800 text-neutral-50' : 'dark:bg-neutral-900 dark:text-neutral-50';
const bgHoverColor = greenTheme ? 'hover:bg-cyan-700' : 'dark:hover:bg-neutral-700';
const bgActiveColor = greenTheme ? 'bg-cyan-900' : 'dark:bg-neutral-800';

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

function navLinkClass({ isActive }: { isActive: boolean }) {
  return ['flex items-center px-4 py-2', bgHoverColor, isActive && bgActiveColor].filter(Boolean).join(' ');
}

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

type NavItemProps = {
  to: string;
  icon: IconDefinition;
  label: string;
  onClick: (event: MouseEvent<HTMLAnchorElement>) => void;
};

function NavItem({ to, icon, label, onClick }: Readonly<NavItemProps>) {
  return (
    <li className="flex shrink-0">
      <NavLink to={to} onClick={onClick} className={navLinkClass}>
        <FontAwesomeIcon icon={icon} className="mr-1" />
        {label}
      </NavLink>
    </li>
  );
}

const PAGES: { to: string; icon: IconDefinition; label: string }[] = [
  { to: ROUTES.packages, icon: faBox, label: 'SBOM' },
  { to: ROUTES.vulnerabilities, icon: faShieldHalved, label: 'Vulnerabilities' },
  { to: ROUTES.scans, icon: faClockRotateLeft, label: 'Scans' },
  { to: ROUTES.refresh, icon: faArrowsRotate, label: 'Refresh' },
  { to: ROUTES.review, icon: faClipboardCheck, label: 'Review' },
  { to: ROUTES.ai, icon: faRobot, label: 'AI' },
  { to: ROUTES.exports, icon: faFileExport, label: 'Export' },
];

// Tree: home link, "Main" navigation (page links only), then the utility controls.
function NavigationBar({ defaultProject, defaultVariant, defaultScope, includeOutdated, loadingScope, onApply, trackedScanCount = 0, finishedScanCount = 0, activeScanCount = 0, onOpenOperationQueue, isAgentOpen, onToggleAgent }: Readonly<Props>) {
  const guardedClick = useGuardedNavigation();
  return (
  <div className={`flex items-stretch font-bold ${bgColor}`}>
    <NavLink to={ROUTES.metrics} onClick={guardedClick(ROUTES.metrics)} end className={navLinkClass}>
      <img src="/vulnscout_logo.png" alt="" className="w-8 h-8 mr-2 align-middle" />
      <span className="flex flex-col items-start gap-0.5">
        <span>VulnScout</span>
        <span className="self-start">
          <VersionDisplay inline showName={false} />
        </span>
      </span>
    </NavLink>

    <nav aria-label="Main" className="min-w-0 flex-1 overflow-x-auto">
      <ul className="flex h-full flex-row items-stretch">
        {PAGES.map(page => (
          <NavItem key={page.to} {...page} onClick={guardedClick(page.to)} />
        ))}
      </ul>
    </nav>

    {trackedScanCount > 0 && (
      <button
        type="button"
        onClick={onOpenOperationQueue}
        title={activeScanCount > 0 ? `${activeScanCount} operation${activeScanCount === 1 ? '' : 's'} in progress` : 'Open operation queue'}
        aria-label={`Open operation queue, ${finishedScanCount} of ${trackedScanCount} finished`}
        className={`flex shrink-0 items-center px-4 py-2 transition-colors ${bgHoverColor}`}
      >
        <FontAwesomeIcon icon={activeScanCount > 0 ? faArrowsRotate : faCheck} className={`mr-2 ${activeScanCount > 0 ? 'animate-spin text-cyan-200' : 'text-green-300'}`} />
        <span className="flex flex-col items-start leading-tight">
          <span className="text-sm font-bold">Operation queue</span>
          <span className="text-xs font-normal tabular-nums opacity-75">{finishedScanCount} / {trackedScanCount} finished</span>
        </span>
      </button>
    )}

    <button type="button" onClick={onToggleAgent} aria-label="Agent chat" aria-expanded={isAgentOpen} aria-controls="agent-panel" title="Agent chat" className={`flex shrink-0 items-center gap-2 px-4 py-2 text-sm font-semibold focus-visible:outline focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-white ${bgHoverColor} ${isAgentOpen ? bgActiveColor : ''}`}>
      <FontAwesomeIcon icon={faCommentDots} /> <span className="hidden sm:inline">Agent</span>
    </button>

    <div className="flex shrink-0 items-stretch">
      <ProjectVariantSelector
        defaultProject={defaultProject}
        defaultVariant={defaultVariant}
        defaultScope={defaultScope}
        includeOutdated={includeOutdated}
        loading={loadingScope}
        onApply={onApply}
      />
    </div>

    <NavLink to={ROUTES.settings} onClick={guardedClick(ROUTES.settings)} className={navLinkClass} aria-label="Settings" title="Settings">
      <FontAwesomeIcon icon={faGear} />
    </NavLink>
  </div>
  );
}

export default NavigationBar;
