import { escape } from "lodash-es";
type Props = {
    severity: string;
    icon?: boolean;
    className?: string;
};

const severityColors: { [key: string]: string } = {
    "CRITICAL": "bg-red-700 text-white",
    "HIGH": "bg-orange-700 text-white",
    "MEDIUM": "bg-yellow-500 text-neutral-900",
    "LOW": "bg-yellow-300 text-neutral-900",
    "UNKNOWN": "bg-gray-500 text-white",
    "NONE": "bg-green-500 text-neutral-900",
}

function SeverityTag ({ severity, className }: Readonly<Props>) {
    const color = severityColors[severity.toUpperCase()] || "bg-gray-500 text-white";

    return (
        <span className={['py-1 px-2', color, escape(className)].join(' ')}>{severity}</span>
    );
}

export default SeverityTag;
