import { useState } from "react";
import type { Variant } from "../handlers/variant";
import { choicePillClass, fieldLabelClass, inputClass, outlineButtonClass, primaryButtonClass } from "../helpers/overviewStyles";

type Props = {
  onCancel: () => void;
  onAddCvss: (vector: string) => void;
  triggerBanner: (message: string, type: "error" | "success") => void;
  variants?: Variant[];
  selectedVariantIds?: string[];
  onSelectedVariantIdsChange?: (variantIds: string[]) => void;
};

function CustomCvss({
  onCancel,
  onAddCvss,
  triggerBanner,
  variants,
  selectedVariantIds,
  onSelectedVariantIdsChange,
}: Props) {
  const [vectorString, setVectorString] = useState("");

  const handleAdd = () => {
    if (!vectorString.trim()) {
      triggerBanner("Please provide a valid CVSS vector string", "error");
      return;
    }
    onAddCvss(vectorString.trim());
    onCancel();
  };

  return (
    <div className="mt-2 space-y-4 rounded-[12px] border border-white/10 bg-white/[0.03] p-4">
      <div className="space-y-1">
        <h3 className="text-[15px] font-semibold text-neutral-50">Custom CVSS</h3>
        <p className="text-[13px] text-neutral-400">
          You can enter a custom CVSS vector to assess the vulnerability with your own parameters.
          You can use an online CVSS calculator to help you generate the vector.
        </p>
      </div>

      {variants && variants.length > 0 && selectedVariantIds && onSelectedVariantIdsChange && (
        <div>
          <p className={fieldLabelClass}>Select variants:</p>
          <div className="flex flex-wrap gap-2">
            {variants.map(v => (
              <label key={v.id} className={`${choicePillClass(selectedVariantIds.includes(v.id))} select-none`}>
                <input
                  type="checkbox"
                  checked={selectedVariantIds.includes(v.id)}
                  onChange={(e) => {
                    if (e.target.checked) {
                      onSelectedVariantIdsChange([...selectedVariantIds, v.id]);
                    } else {
                      onSelectedVariantIdsChange(selectedVariantIds.filter(id => id !== v.id));
                    }
                  }}
                  className="h-4 w-4 accent-sfl-light"
                />
                <span>{v.name}</span>
              </label>
            ))}
          </div>
        </div>
      )}

      <div>
        <label className={fieldLabelClass}>Vector String</label>
        <input
          type="text"
          value={vectorString}
          onChange={(e) => setVectorString(e.target.value)}
          className={`${inputClass} font-mono text-[13px]`}
          placeholder="e.g., CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        />
      </div>

      <div className="flex justify-end gap-2">
        <button
          onClick={onCancel}
          className={outlineButtonClass}
        >
          Cancel
        </button>
        <button
          onClick={handleAdd}
          className={primaryButtonClass}
        >
          Add
        </button>
      </div>
    </div>
  );
}

export default CustomCvss;
