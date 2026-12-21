import type { CVSS } from "../handlers/vulnerabilities";

type Props = {
    data: CVSS;
};

const ARC = "M 20 100 A 80 80 0 0 1 180 100";

const scoreTone = (score: number): { stroke: string; text: string; label: string } => {
    if (score >= 9.0) return { stroke: "stroke-red-600", text: "text-red-300", label: "Critical" };
    if (score >= 7.0) return { stroke: "stroke-orange-500", text: "text-orange-300", label: "High" };
    if (score >= 4.0) return { stroke: "stroke-yellow-500", text: "text-yellow-300", label: "Medium" };
    if (score > 0.0) return { stroke: "stroke-yellow-300", text: "text-yellow-200", label: "Low" };
    return { stroke: "stroke-green-500", text: "text-green-300", label: "None" };
};

function CvssGauge ({ data }: Readonly<Props>) {
    if (data.base_score === null) {
        return (
            <div className="flex aspect-[2] w-full flex-col items-center justify-center gap-1">
                <span className="text-[24px] font-semibold text-neutral-300">Unknown</span>
                <span className="text-[13px] text-neutral-400">{data.author}</span>
            </div>
        );
    }

    if (typeof data.base_score !== 'number' || data.base_score < 0.0 || data.base_score > 10.0)
        return <></>;

    const tone = scoreTone(data.base_score);
    const filled = Math.max(0, Math.min(100, data.base_score * 10));

    return (
    <div className="mx-auto w-full max-w-[260px]">
        <div className="relative">
        <svg viewBox="0 0 200 110" className="w-full" aria-hidden="true">
            <path d={ARC} pathLength={100} fill="none" strokeWidth={14} strokeLinecap="round" className="stroke-white/10" />
            {filled > 0 && (
                <path
                    d={ARC}
                    pathLength={100}
                    fill="none"
                    strokeWidth={14}
                    strokeLinecap="round"
                    strokeDasharray={`${filled} 100`}
                    className={`${tone.stroke} transition-[stroke-dasharray] duration-500`}
                />
            )}
        </svg>
        <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
            <span className="text-[30px] font-semibold leading-none tabular-nums text-neutral-50">{data.base_score}</span>
            <span aria-hidden="true" className={`mt-1 text-[12px] font-semibold uppercase tracking-[.08em] ${tone.text}`}>{tone.label}</span>
        </div>
        </div>
        <div className="mt-2 truncate text-center text-[13px] text-neutral-400">{data.author}</div>
    </div>
    );
}

export default CvssGauge;
