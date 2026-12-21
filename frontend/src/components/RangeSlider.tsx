import { useState, useMemo, useCallback } from "react";

type Props = {
  min: number;
  max: number;
  step?: number;
  initialMin?: number;
  initialMax?: number;
  onChange?: (range: { min: number; max: number }) => void;
  /** Shown above the track next to the selected range; also names both thumbs. */
  label?: string;
};

const thumbClass = [
  "pointer-events-none absolute inset-0 h-full w-full appearance-none bg-transparent focus:outline-none",
  "[&::-webkit-slider-thumb]:pointer-events-auto [&::-webkit-slider-thumb]:h-4 [&::-webkit-slider-thumb]:w-4 [&::-webkit-slider-thumb]:cursor-pointer [&::-webkit-slider-thumb]:appearance-none [&::-webkit-slider-thumb]:rounded-full [&::-webkit-slider-thumb]:border-2 [&::-webkit-slider-thumb]:border-sfl-light [&::-webkit-slider-thumb]:bg-white",
  "[&::-moz-range-thumb]:pointer-events-auto [&::-moz-range-thumb]:h-4 [&::-moz-range-thumb]:w-4 [&::-moz-range-thumb]:cursor-pointer [&::-moz-range-thumb]:rounded-full [&::-moz-range-thumb]:border-2 [&::-moz-range-thumb]:border-sfl-light [&::-moz-range-thumb]:bg-white",
  "focus-visible:[&::-webkit-slider-thumb]:ring-2 focus-visible:[&::-webkit-slider-thumb]:ring-sfl-light focus-visible:[&::-webkit-slider-thumb]:ring-offset-2 focus-visible:[&::-webkit-slider-thumb]:ring-offset-zinc-800",
].join(" ");

export default function RangeSlider({
  min,
  max,
  step = 1,
  initialMin = min,
  initialMax = max,
  onChange,
  label,
}: Props) {
  const [minVal, setMinVal] = useState(initialMin);
  const [maxVal, setMaxVal] = useState(initialMax);

  const percent = useCallback((value: number) => ((value - min) / (max - min)) * 100, [min, max]);
  
  const minPercent = useMemo(() => percent(minVal), [minVal, percent]);
  const maxPercent = useMemo(() => percent(maxVal), [maxVal, percent]);

  const updateMin = (v: number) => {
    const next = Math.min(v, maxVal); // clamp to maxVal
    setMinVal(next);
    onChange?.({ min: next, max: maxVal });
  };

  const updateMax = (v: number) => {
    const next = Math.max(v, minVal); // clamp to minVal
    setMaxVal(next);
    onChange?.({ min: minVal, max: next });
  };

  return (
    <div className="w-full py-1">
      <div className="mb-1 flex items-baseline justify-between gap-3 text-[13px]">
        <span className="text-neutral-200">{label}</span>
        <span className="font-mono tabular-nums text-neutral-100">{minVal} – {maxVal}</span>
      </div>

      <div className="relative h-6">
        <div className="absolute left-0 right-0 top-1/2 h-1.5 -translate-y-1/2 rounded-full bg-white/15" />
        <div
          className="absolute top-1/2 h-1.5 -translate-y-1/2 rounded-full bg-sfl-light"
          style={{
            left: `${minPercent}%`,
            width: `${maxPercent - minPercent}%`,
          }}
        />
        <input
          type="range"
          aria-label={`${label ?? 'Range'} minimum`}
          min={min}
          max={max}
          step={step}
          value={minVal}
          onChange={(e) => updateMin(Number(e.target.value))}
          className={thumbClass}
          style={{ zIndex: minVal > max - (max - min) * 0.05 ? 5 : 3 }}
        />
        <input
          type="range"
          aria-label={`${label ?? 'Range'} maximum`}
          min={min}
          max={max}
          step={step}
          value={maxVal}
          onChange={(e) => updateMax(Number(e.target.value))}
          className={thumbClass}
          style={{ zIndex: 4 }}
        />
      </div>
    </div>
  );
}
