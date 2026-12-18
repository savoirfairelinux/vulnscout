import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";
import type { ReactNode } from "react";

type MessageBannerProps = {
  type: "error" | "success" | "info" | "warning";
  message: ReactNode;
  isVisible: boolean;
  onClose: () => void;
};

const bannerConfig = {
  error: { styles: "bg-red-800 border-red-700/60", ring: "focus-visible:ring-offset-red-800", Icon: XCircle },
  success: { styles: "bg-emerald-800 border-emerald-700/60", ring: "focus-visible:ring-offset-emerald-800", Icon: CheckCircle2 },
  info: { styles: "bg-sky-800 border-sky-700/60", ring: "focus-visible:ring-offset-sky-800", Icon: Info },
  warning: { styles: "bg-amber-800 border-amber-700/60", ring: "focus-visible:ring-offset-amber-800", Icon: AlertTriangle },
};

function MessageBanner({ type, message, isVisible, onClose }: MessageBannerProps) {
  if (!isVisible) return null;

  const { styles, ring, Icon } = bannerConfig[type];

  return (
    <div role="alert" className={`${styles} relative mb-4 flex items-center gap-3 rounded-[14px] border px-4 py-3 text-white shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)]`}>
      <Icon aria-hidden="true" size={18} strokeWidth={2} className="shrink-0" />
      <p className="min-w-0 flex-1 text-[14px] font-medium leading-5">{message}</p>
      <button
        onClick={onClose}
        className={`inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-white/90 transition-colors hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light focus-visible:ring-offset-2 ${ring}`}
      >
        <span className="sr-only">Dismiss</span>
        <X aria-hidden="true" size={16} strokeWidth={2} />
      </button>
    </div>
  );
}

export default MessageBanner;
