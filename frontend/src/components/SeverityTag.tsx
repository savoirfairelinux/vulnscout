import { escape } from "lodash-es";
type Props = {
    severity: string;
    icon?: boolean;
    className?: string;
    variant?: "solid" | "pill";
};

const severityColors: { [key: string]: string } = {
    "CRITICAL": "bg-red-500",
    "HIGH": "bg-orange-600",
    "MEDIUM": "bg-yellow-500",
    "LOW": "bg-yellow-300",
    "UNKNOWN": "bg-gray-500",
    "NONE": "bg-green-500",
}

// Refreshed style: always a dot plus the word, never color alone.
const pillColors: { [key: string]: { pill: string; dot: string } } = {
    "CRITICAL": { pill: "bg-red-500/15 text-red-300", dot: "bg-red-500" },
    "HIGH": { pill: "bg-orange-600/20 text-orange-300", dot: "bg-orange-600" },
    "MEDIUM": { pill: "bg-yellow-500/15 text-yellow-300", dot: "bg-yellow-500" },
    "LOW": { pill: "bg-yellow-300/15 text-yellow-200", dot: "bg-yellow-300" },
    "UNKNOWN": { pill: "bg-gray-400/15 text-gray-300", dot: "bg-gray-400" },
    "NONE": { pill: "bg-green-500/15 text-green-300", dot: "bg-green-500" },
}

function SeverityTag ({ severity, className, variant = "solid" }: Readonly<Props>) {
    if (variant === "pill") {
        const colors = pillColors[severity.toUpperCase()] ?? pillColors.UNKNOWN;
        const label = severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase();
        return (
            <span className={['inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[13px] font-semibold leading-5 whitespace-nowrap', colors.pill, escape(className)].join(' ')}>
                <span aria-hidden="true" className={['h-2 w-2 rounded-full', colors.dot].join(' ')} />
                {label}
            </span>
        );
    }

    const color = severityColors[severity.toUpperCase()] || "bg-gray-500";

    return (
        <span className={['py-1 px-2', color, escape(className)].join(' ')}>{severity}</span>
    );
}

export default SeverityTag;
