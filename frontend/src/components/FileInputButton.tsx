import { useRef } from "react";
import type { InputHTMLAttributes, ReactNode } from "react";
import { outlineButtonClass } from "../helpers/overviewStyles";

type Props = Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "className"> & {
    buttonLabel: string;
    status?: string;
    buttonClassName?: string;
    icon?: ReactNode;
    statusClassName?: string;
};

/** Native file inputs render browser-locale text; this keeps the picker UI in English. */
function FileInputButton({ buttonLabel, status, buttonClassName, icon, statusClassName, disabled, ...inputProps }: Props) {
    const ref = useRef<HTMLInputElement>(null);
    return (
        <div className="flex items-center gap-3 text-[14px] text-neutral-300">
            <input {...inputProps} ref={ref} type="file" className="hidden" disabled={disabled} />
            <button
                type="button"
                disabled={disabled}
                onClick={() => ref.current?.click()}
                className={buttonClassName ?? outlineButtonClass}
            >
                {icon}
                {buttonLabel}
            </button>
            {status && <span className={statusClassName ?? "text-neutral-400"}>{status}</span>}
        </div>
    );
}

export default FileInputButton;
