import { useEffect, useState } from "react";
import Config from "../handlers/config";
import type { NativeScanPreferences } from "../handlers/project";
import { AlertTriangle, Check, Filter, LoaderCircle } from "lucide-react";
import { fieldLabelClass, primaryButtonClass, textareaClass } from "../helpers/overviewStyles";
import { SettingsCard } from "./SettingsParts";

export default function NativePackageSettings() {
    const [configuration, setConfiguration] = useState<NativeScanPreferences | null>(null);
    const [names, setNames] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [saved, setSaved] = useState(false);

    useEffect(() => {
        const controller = new AbortController();
        Config.nativePackages(undefined, controller.signal).then(value => {
            if (controller.signal.aborted) return;
            setConfiguration(value);
            setNames(value.native_package_exceptions.join("\n"));
        }).catch((reason: unknown) => {
            if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : "Failed to load native-package settings.");
        });
        return () => controller.abort();
    }, []);

    async function save(event: React.FormEvent) {
        event.preventDefault();
        if (!configuration || busy) return;
        const exceptions = [...new Set(names.split(/[\n,]+/).map(name => name.trim().toLowerCase()).filter(Boolean))].sort();
        setError(null);
        setSaved(false);
        if (exceptions.length > 1000 || exceptions.some(name => name.length > 255 || !name.endsWith("-native"))) {
            setError("Enter up to 1000 package names ending in -native, each at most 255 characters.");
            return;
        }
        setBusy(true);
        try {
            const updated = await Config.nativePackages({ ...configuration, native_package_exceptions: exceptions });
            setConfiguration(updated);
            setNames(updated.native_package_exceptions.join("\n"));
            setSaved(true);
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : "Failed to save native-package settings.");
        } finally {
            setBusy(false);
        }
    }

    return <SettingsCard
        icon={<Filter size={18} strokeWidth={2} />}
        title="Global native-package exclusions"
        headingId="settings-heading-native"
    >
        <p className="text-[14px] text-neutral-300">Default scan filters for projects without saved selections. Saved project selections override these defaults. Changes apply the next time the scan wizard opens.</p>
        {error && <p role="alert" className="mt-3 flex items-center gap-1.5 text-[13px] text-red-300"><AlertTriangle aria-hidden="true" size={14} />{error}</p>}
        {!configuration && !error && <p role="status" className="mt-3 flex items-center gap-2 text-[13px] text-neutral-300"><LoaderCircle aria-hidden="true" size={14} className="animate-spin" />Loading native-package settings...</p>}
        {configuration && <form onSubmit={save} className="mt-4 space-y-4">
            <label className="flex items-center gap-2.5 text-[14px] text-neutral-100">
                <input type="checkbox" checked={configuration.exclude_native} disabled={busy}
                    onChange={event => { setConfiguration({ ...configuration, exclude_native: event.target.checked }); setSaved(false); }}
                    className="h-4 w-4 accent-cyan-600" />
                Exclude native packages by default
            </label>
            <div>
                <label htmlFor="global-native-exceptions" className={fieldLabelClass + " !mb-0.5"}>Native packages to scan by default</label>
                <p id="global-native-help" className="text-[13px] text-neutral-400">Exceptions to native exclusion. Enter one package name per line, or separate names with commas. Names must end in -native. This list is retained when exclusion is disabled.</p>
                <textarea id="global-native-exceptions" aria-describedby="global-native-help" rows={5} value={names} disabled={busy}
                    onChange={event => { setNames(event.target.value); setSaved(false); }}
                    className={`${textareaClass} mt-2 font-mono text-[13px]`} />
            </div>
            <div className="flex flex-wrap items-center gap-3">
                <button type="submit" disabled={busy} aria-busy={busy} className={primaryButtonClass}>
                    {busy && <LoaderCircle aria-hidden="true" size={16} className="animate-spin" />}
                    {busy ? "Saving..." : "Save native-package defaults"}
                </button>
                {saved && <p role="status" className="flex items-center gap-1.5 text-[13px] text-emerald-300"><Check aria-hidden="true" size={14} />Global native-package defaults saved.</p>}
            </div>
        </form>}
    </SettingsCard>;
}
