import { useRef } from "react";
import type { VariantDraft, StrideThreat } from "../../handlers/context";
import { STRIDE_CATEGORIES, nextId } from "../../helpers/strideModel";
import FieldErrorText from "./FieldErrorText";
import { RequiredMark, RequiredNote } from "./RequiredMark";
import { describeField } from "./fieldErrors";
import { CELL, CELL_TEXTAREA, EditableTable, RemoveButton, RowIdHeader, TableCard, TH } from "./SystemTables";
import { CHECKBOX, FIELD, HELP, TABLE_ROW, checkOptionClass } from "./styles";

type Props = {
    draft: VariantDraft;
    onDraftChange: (draft: VariantDraft) => void;
    fieldErrors: Record<string, string>;
    disabled?: boolean;
};

const REMOVE_HINT = 'Untick it from its risks first.';

function TargetList({ draft, threat, index, errors, disabled, onChange }: Readonly<{
    draft: VariantDraft; threat: StrideThreat; index: number; errors: Record<string, string>;
    disabled: boolean; onChange: (targetIds: string[]) => void;
}>) {
    const path = `threats[${index}].target_ids`;
    const options = [...draft.stride.components, ...draft.stride.interactions];
    const toggle = (id: string, checked: boolean) =>
        onChange(checked ? [...threat.target_ids, id] : threat.target_ids.filter(t => t !== id));
    return (
        <td className={CELL}>
            <fieldset {...describeField(path, errors)}>
                <legend className="sr-only">{`Threat ${threat.id} targets`}</legend>
                {options.length === 0 && <p className={HELP}>Add components or interactions first.</p>}
                {/* About six targets before the list scrolls. */}
                <div className="flex max-h-[13rem] min-w-[12rem] flex-col gap-1.5 overflow-y-auto pr-1">
                    {options.map(option => {
                        const checked = threat.target_ids.includes(option.id);
                        return (
                            <label key={option.id} className={checkOptionClass(checked)}>
                                <input type="checkbox" className={CHECKBOX} checked={checked} disabled={disabled}
                                    onChange={e => toggle(option.id, e.target.checked)} />
                                {`${option.id} ${option.name}`.trim()}
                            </label>
                        );
                    })}
                </div>
            </fieldset>
            <FieldErrorText path={path} errors={errors} />
        </td>
    );
}

function ThreatRow({ draft, threat, index, errors, disabled, onEdit, onRemove }: Readonly<{
    draft: VariantDraft; threat: StrideThreat; index: number; errors: Record<string, string>; disabled: boolean;
    onEdit: (index: number, patch: Partial<StrideThreat>) => void; onRemove: (index: number) => void;
}>) {
    const categoryPath = `threats[${index}].category`;
    const descriptionPath = `threats[${index}].description`;
    const letter = STRIDE_CATEGORIES.find(c => c.key === threat.category)?.letter;
    return (
        <tr className={TABLE_ROW}>
            <RowIdHeader id={threat.id} />
            <td className={CELL}>
                <div className="flex items-center gap-2">
                <span aria-hidden="true"
                    className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-violet-500/20 text-[13px] font-bold text-violet-200">
                    {letter ?? '?'}
                </span>
                <select className={`${FIELD} !h-8 min-w-[12rem] !text-[13px]`} aria-label={`Threat ${threat.id} STRIDE category`} value={threat.category}
                    disabled={disabled} onChange={e => onEdit(index, { category: e.target.value })}
                    aria-required="true" {...describeField(categoryPath, errors)}>
                    {STRIDE_CATEGORIES.map(c => <option key={c.key} value={c.key}>{c.label}</option>)}
                </select>
                </div>
                <FieldErrorText path={categoryPath} errors={errors} />
            </td>
            <td className={CELL}>
                <textarea rows={2} className={`${CELL_TEXTAREA} min-w-[14rem]`} aria-label={`Threat ${threat.id} description`}
                    value={threat.description} disabled={disabled}
                    onChange={e => onEdit(index, { description: e.target.value })}
                    {...describeField(descriptionPath, errors)} />
                <FieldErrorText path={descriptionPath} errors={errors} />
            </td>
            <TargetList draft={draft} threat={threat} index={index} errors={errors} disabled={disabled}
                onChange={ids => onEdit(index, { target_ids: ids })} />
            <RemoveButton noun="threat" id={threat.id} hintId={`ai-variant-threats-${index}-blocked`}
                blocked={draft.stride.risks.some(r => r.threat_ids.includes(threat.id))} hint={REMOVE_HINT}
                disabled={disabled} onClick={() => onRemove(index)} />
        </tr>
    );
}

function ThreatModelTab({ draft, onDraftChange, fieldErrors, disabled = false }: Readonly<Props>) {
    const removedIds = useRef<string[]>([]);
    const { stride } = draft;
    const update = (patch: Partial<typeof stride>) => onDraftChange({ ...draft, stride: { ...stride, ...patch } });
    const add = () => update({
        threats: [...stride.threats, {
            id: nextId(stride.threats, 'T', removedIds.current), category: 'spoofing', description: '', target_ids: [],
        }],
    });
    const edit = (index: number, patch: Partial<StrideThreat>) =>
        update({ threats: stride.threats.map((t, i) => (i === index ? { ...t, ...patch } : t)) });
    const remove = (index: number) => {
        removedIds.current = [...removedIds.current, stride.threats[index].id];
        update({ threats: stride.threats.filter((_, i) => i !== index) });
    };
    return (
        <div className="space-y-4">
            <FieldErrorText path="threat_model" errors={fieldErrors} />
            <RequiredNote />
            <TableCard headingId="ai-variant-threats-heading" title="Threats" count={stride.threats.length}
                addLabel="Add threat" addDisabled={disabled} onAdd={add}>
                <EditableTable headingId="ai-variant-threats-heading" headers={[
                    <th key="id" scope="col" className={TH}>ID</th>,
                    <th key="category" scope="col" className={TH}>STRIDE category<RequiredMark /></th>,
                    <th key="description" scope="col" className={TH}>Description</th>,
                    <th key="targets" scope="col" className={TH}>Targets<RequiredMark /></th>,
                    <th key="remove" scope="col" className={TH}><span className="sr-only">Remove</span></th>,
                ]} empty={stride.threats.length === 0 ? 'No threats yet.' : undefined}>
                    {stride.threats.map((threat, index) => (
                        <ThreatRow key={threat.id} draft={draft} threat={threat} index={index}
                            errors={fieldErrors} disabled={disabled} onEdit={edit} onRemove={remove} />
                    ))}
                </EditableTable>
            </TableCard>
        </div>
    );
}

export default ThreatModelTab;
