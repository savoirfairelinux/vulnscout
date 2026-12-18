import { forwardRef } from "react";
import type { ReactNode } from "react";

type Props = {
    children: ReactNode;
    id?: string;
    role?: "dialog" | "menu" | "tooltip";
    className?: string;
};

const PopoverSurface = forwardRef<HTMLDivElement, Readonly<Props>>(function PopoverSurface({ children, id, role = "dialog", className = "" }, ref) {
    return (
        <div
            ref={ref}
            id={id}
            role={role}
            className={`absolute right-0 top-full z-50 mt-2 w-[min(25rem,calc(100vw-2rem))] rounded-[12px] border border-cyan-800/70 bg-neutral-900 p-4 text-left text-[13px] font-normal leading-5 text-neutral-200 shadow-[0_16px_40px_-12px_rgba(0,0,0,0.7)] ${className}`.trim()}
        >
            {children}
        </div>
    );
});

export default PopoverSurface;