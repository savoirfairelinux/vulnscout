import type { VariantDraft } from "../../handlers/context";
import FieldErrorText from "./FieldErrorText";
import HostFolders from "./HostFolders";
import { describeField } from "./fieldErrors";
import { LABEL, TEXTAREA } from "./styles";

type Props = {
    draft: VariantDraft;
    onDraftChange: (draft: VariantDraft) => void;
    variantId: string;
    projectName: string;
    variantName: string;
    fieldErrors: Record<string, string>;
    disabled?: boolean;
    /** Makes context fields read-only while the AI drafts the variant. */
    locked?: boolean;
};

type TextKey = 'variant_description' | 'environment' | 'other_info';

const fieldId = (key: string) => `ai-variant-${key.replace(/_/g, '-')}`;

function ContextTab({ draft, onDraftChange, variantId, projectName, variantName, fieldErrors, disabled = false, locked = false }: Readonly<Props>) {
    const setText = (key: TextKey, value: string) => onDraftChange({ ...draft, [key]: value });
    const textArea = (key: TextKey, label: string) => (
        <>
            <label className={LABEL} htmlFor={fieldId(key)}>{label}</label>
            <textarea
                id={fieldId(key)}
                className={TEXTAREA}
                value={draft[key]}
                onChange={e => setText(key, e.target.value)}
                disabled={locked}
                {...describeField(key, fieldErrors)}
            />
            <FieldErrorText path={key} errors={fieldErrors} />
        </>
    );

    return (
        <div className="space-y-5">
            <div>{textArea('variant_description', 'Variant description')}</div>
            <HostFolders
                key={`host-folders-${variantId}`}
                variantId={variantId}
                projectName={projectName}
                variantName={variantName}
                disabled={disabled || locked}
            />
            <div className="grid gap-5 lg:grid-cols-2">
                <div>{textArea('environment', 'Environment')}</div>
                <div>{textArea('other_info', 'Other information')}</div>
            </div>
        </div>
    );
}

export default ContextTab;
