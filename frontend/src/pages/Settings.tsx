import { useState, useEffect, useCallback, useRef } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeftRight,
  Bug,
  Check,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Download,
  File,
  FileText,
  Folder,
  KeyRound,
  Layers,
  LoaderCircle,
  Pencil,
  Plus,
  SlidersHorizontal,
  SquarePen,
  Trash2,
  X,
} from "lucide-react";
import Projects from "../handlers/project";
import type { Project } from "../handlers/project";
import Variants from "../handlers/variant";
import { waitForOperation } from "../handlers/operationStore";
import type { Variant } from "../handlers/variant";
import Config from "../handlers/config";
import NvdApiKey from "../handlers/nvdApiKey";
import ScansHandler from "../handlers/scans";
import type { EmptyScanPreview, OrphanedVulnerabilityPreview, OutdatedDataPreview } from "../handlers/scans";
import ConfirmationModal from "../components/ConfirmationModal";
import InlineAddInput from "../components/InlineAddInput";
import InlineRenameInput from "../components/InlineRenameInput";
import MessageBanner from "../components/MessageBanner";
import ModalShell, { ModalActions, ModalButton } from "../components/ModalShell";
import { Badge } from "../components/HistoryWidgets";
import { SettingsCard } from "../components/SettingsParts";
import {
  dangerOutlineButtonClass,
  fieldHintClass,
  fieldLabelClass,
  iconButtonClass,
  inputClass,
  outlineButtonClass,
  primaryButtonClass,
} from "../helpers/overviewStyles";
import {
  codeChipClass,
  envHintClass,
  pageTagClass,
  settingsCountPillClass,
  settingsDashedButtonClass,
  settingsListRowClass,
  settingsNavItemClass,
  settingsOverlineClass,
  settingsRenameButtonClass,
  settingsTreeButtonClass,
  settingsTreeRowClass,
  settingsVariantRowClass,
} from "../helpers/settingsStyles";
import Transfer from "./Transfer";
import NotFound from "./NotFound";
import { ROUTES, SETTINGS_PATHS, parseSettingsPath, settingsProjectPath, settingsVariantPath } from "../routes";
import CustomExportContentManager from "../components/CustomExportContentManager";
import NativePackageSettings from "../components/NativePackageSettings";
import FileInputButton from "../components/FileInputButton";
import type { AgentViewContext } from "../types/agent";

type Props = {
  onAgentContextChange?: (context: AgentViewContext) => void;
  onDataChanged?: (message?: string) => void;
  onLoadingMessage?: (message: string | null) => void;
  projectId?: string;
};

/** Navigation state understood by the Settings page. */
export type SettingsNavState = { settingsFlash?: string; openNewProject?: boolean };

type FeedbackMsg = { text: string; type: "success" | "error" } | null;
type AddKey = "project" | `tree-variant:${string}` | "page-variant" | null;
type AdditionalCleanup =
  | { kind: "empty-scans"; scans: EmptyScanPreview[] }
  | { kind: "orphaned-vulnerabilities"; vulnerabilities: OrphanedVulnerabilityPreview[] };

function nextRequest(seqs: Record<string, number>, key: string) {
  seqs[key] = (seqs[key] ?? 0) + 1;
  return seqs[key];
}

function Settings({ onDataChanged, onLoadingMessage, projectId, onAgentContextChange }: Readonly<Props>) {
  // ---- Section, project and variant come from the URL ----
  const location = useLocation();
  const navigate = useNavigate();
  const route = parseSettingsPath(location.pathname);
  const selectedProjectId = route.kind === "project" || route.kind === "variant" ? route.projectId : "";
  const selectedVariantId = route.kind === "variant" ? route.variantId : "";
  const navState = location.state as SettingsNavState | null;
  // Lets async continuations detect that the user moved to another project/variant meanwhile.
  const routeIdsRef = useRef({ projectId: selectedProjectId, variantId: selectedVariantId });
  routeIdsRef.current = { projectId: selectedProjectId, variantId: selectedVariantId };
  const locationKeyRef = useRef(location.key);
  locationKeyRef.current = location.key;

  useEffect(() => {
    onAgentContextChange?.({ section: route.kind, selectedProjectId: selectedProjectId || projectId });
  }, [route.kind, selectedProjectId, projectId, onAgentContextChange]);

  // ---- Unmount guard for async operations ----
  const unmountedRef = useRef(false);
  const uploadWaitRef = useRef<AbortController | null>(null);
  const loadingMessageRef = useRef(onLoadingMessage);
  loadingMessageRef.current = onLoadingMessage;
  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      uploadWaitRef.current?.abort();
      loadingMessageRef.current?.(null);
    };
  }, []);

  // ---- Shared data ----
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectsLoaded, setProjectsLoaded] = useState(false);
  const [projectsLoadFailed, setProjectsLoadFailed] = useState(false);
  const [projectVariants, setProjectVariants] = useState<Record<string, Variant[]>>({});
  const [variantLoadFailedIds, setVariantLoadFailedIds] = useState<Set<string>>(new Set());
  const [expandedProjectIds, setExpandedProjectIds] = useState<Set<string>>(new Set());
  const [openAddKey, setOpenAddKey] = useState<AddKey>(null);
  // Per-project request counter so an older Variants.list response never overwrites a newer one.
  const variantRequestSeqRef = useRef<Record<string, number>>({});

  // Monotonic counter so an older Projects.list response never overwrites a newer one.
  const projectListSeqRef = useRef(0);

  const loadProjects = useCallback(() => {
    const seq = ++projectListSeqRef.current;
    // A failed reload keeps the previous list; only a never-loaded list is an error.
    Projects.list()
      .then((list) => {
        if (seq !== projectListSeqRef.current) return;
        setProjects(list);
        setProjectsLoaded(true);
        setProjectsLoadFailed(false);
      })
      .catch(() => {
        if (seq === projectListSeqRef.current) setProjectsLoadFailed(true);
      });
  }, []);

  const [configBusy, setConfigBusy] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);
  const [configSaved, setConfigSaved] = useState<string | null>(null);
  const [showAuthorHint, setShowAuthorHint] = useState(false);
  const authorHintRef = useRef<HTMLDivElement>(null);
  const [configForm, setConfigForm] = useState({
    product_name: "",
    author_name: "",
    client_name: "",
    contact_email: "",
  });

  useEffect(() => {
    if (!showAuthorHint) return;

    const closeHintOnOutsideClick = (event: MouseEvent) => {
      if (!authorHintRef.current?.contains(event.target as Node)) {
        setShowAuthorHint(false);
      }
    };

    document.addEventListener("mousedown", closeHintOnOutsideClick);
    return () => document.removeEventListener("mousedown", closeHintOnOutsideClick);
  }, [showAuthorHint]);

  // ---- Grype settings ----
  const [grypeMemlimitInput, setGrypeMemlimitInput] = useState("");
  const [grypeMemlimitBusy, setGrypeMemlimitBusy] = useState(false);
  const [grypeMemlimitMsg, setGrypeMemlimitMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // ---- NVD API Key ----
  const [nvdKeyInput, setNvdKeyInput] = useState("");
  const [nvdMaskedKey, setNvdMaskedKey] = useState("");
  const [nvdHasKey, setNvdHasKey] = useState(false);
  const [nvdBusy, setNvdBusy] = useState(false);
  const [nvdMsg, setNvdMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);
  const [nvdEditing, setNvdEditing] = useState(false);
  const [confirmRemoveNvdKey, setConfirmRemoveNvdKey] = useState(false);

  // ---- Global data maintenance ----
  const [confirmDeleteOutdatedData, setConfirmDeleteOutdatedData] = useState(false);
  const [clearVulnerabilityHistory, setClearVulnerabilityHistory] = useState(false);
  const [outdatedDataPreview, setOutdatedDataPreview] = useState<OutdatedDataPreview | null>(null);
  const [loadingOutdatedDataPreview, setLoadingOutdatedDataPreview] = useState(false);
  const [deletingOutdatedData, setDeletingOutdatedData] = useState(false);
  const [outdatedDataMessage, setOutdatedDataMessage] = useState<FeedbackMsg>(null);
  const [pendingCleanup, setPendingCleanup] = useState<AdditionalCleanup | null>(null);
  const [additionalCleanupBusy, setAdditionalCleanupBusy] = useState(false);
  const maintenanceBusy = loadingOutdatedDataPreview || deletingOutdatedData || additionalCleanupBusy;
  const maintenanceStatus = loadingOutdatedDataPreview || additionalCleanupBusy
    ? "Scanning..."
    : deletingOutdatedData
      ? "Deleting..."
      : null;

  useEffect(() => {
    Config.get()
      .then((config) => {
        if (unmountedRef.current) return;
        setConfigForm({
          product_name: config.product_name,
          author_name: config.author_name,
          client_name: config.client_name,
          contact_email: config.contact_email,
        });
        setGrypeMemlimitInput(config.grype_memlimit ?? "");
      })
      .catch(() => {
        if (unmountedRef.current) return;
        setConfigError("Failed to load report metadata settings.");
      });
  }, []);

  const handleSaveConfig = async () => {
    if (configBusy) return;
    setConfigBusy(true);
    setConfigError(null);
    setConfigSaved(null);
    try {
      const updated = await Config.patch(configForm);
      if (unmountedRef.current) return;
      setConfigForm({
        product_name: updated.product_name,
        author_name: updated.author_name,
        client_name: updated.client_name,
        contact_email: updated.contact_email,
      });
      setConfigSaved("Report metadata settings saved.");
      onDataChanged?.("Updating default settings...");
    } catch (e: any) {
      if (unmountedRef.current) return;
      setConfigError(e?.message || "Failed to save report metadata settings.");
    } finally {
      if (!unmountedRef.current) {
        setConfigBusy(false);
      }
    }
  };

  const handleSaveGrypeSetting = async () => {
    if (grypeMemlimitBusy) return;
    setGrypeMemlimitBusy(true);
    setGrypeMemlimitMsg(null);
    try {
      const updated = await Config.patch({ grype_memlimit: grypeMemlimitInput.trim() });
      if (unmountedRef.current) return;
      setGrypeMemlimitInput(updated.grype_memlimit ?? "");
      setGrypeMemlimitMsg({ text: "Grype memory limit saved.", type: "success" });
    } catch (e: any) {
      if (unmountedRef.current) return;
      setGrypeMemlimitMsg({ text: e?.message || "Failed to save Grype settings.", type: "error" });
    } finally {
      if (!unmountedRef.current) setGrypeMemlimitBusy(false);
    }
  };

  useEffect(() => {
    loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    let cancelled = false;

    const seqs = projects.map((project) => nextRequest(variantRequestSeqRef.current, project.id));
    Promise.allSettled(projects.map((project) => Variants.list(project.id))).then((results) => {
      if (cancelled) return;
      // A newer request for a project (create/reload) already owns its list.
      const isFresh = (index: number) => variantRequestSeqRef.current[projects[index].id] === seqs[index];
      // A failed fetch keeps that project's previous list; with none, it stays unloaded and is flagged.
      setProjectVariants((prev) => {
        const next: Record<string, Variant[]> = {};
        projects.forEach((project, index) => {
          const result = results[index];
          if (isFresh(index) && result.status === "fulfilled") next[project.id] = result.value;
          else if (prev[project.id]) next[project.id] = prev[project.id];
        });
        return next;
      });
      setVariantLoadFailedIds(new Set(projects
        .filter((_, index) => isFresh(index) && results[index].status === "rejected")
        .map((project) => project.id)));
    });

    return () => { cancelled = true; };
  }, [projects]);

  const toggleProject = (projectId: string) => {
    setExpandedProjectIds((current) => {
      const next = new Set(current);
      if (next.has(projectId)) next.delete(projectId);
      else next.add(projectId);
      return next;
    });
  };

  useEffect(() => {
    if (!selectedProjectId) return;
    setExpandedProjectIds((current) => current.has(selectedProjectId) ? current : new Set(current).add(selectedProjectId));
  }, [selectedProjectId]);

  // Load NVD API key status on mount
  useEffect(() => {
    NvdApiKey.get()
      .then((data) => {
        if (unmountedRef.current) return;
        setNvdHasKey(data.has_key);
        setNvdMaskedKey(data.masked_key);
      })
      .catch(() => {});
  }, []);

  const handleSaveNvdKey = async () => {
    if (nvdBusy || !nvdKeyInput.trim()) return;
    setNvdBusy(true);
    setNvdMsg(null);
    try {
      const result = await NvdApiKey.set(nvdKeyInput.trim());
      if (unmountedRef.current) return;
      if (!result.ok) {
        setNvdMsg({ text: result.error ?? "Failed to save NVD API key.", type: "error" });
      } else {
        setNvdHasKey(result.has_key);
        setNvdMaskedKey(result.masked_key);
        setNvdKeyInput("");
        setNvdEditing(false);
        setNvdMsg({
          text: result.warning ?? "NVD API key saved.",
          type: result.warning ? "error" : "success",
        });
      }
    } catch {
      if (unmountedRef.current) return;
      setNvdMsg({ text: "Failed to save NVD API key.", type: "error" });
    } finally {
      if (!unmountedRef.current) setNvdBusy(false);
    }
  };

  const handleRemoveNvdKey = async () => {
    setConfirmRemoveNvdKey(false);
    setNvdBusy(true);
    setNvdMsg(null);
    try {
      const result = await NvdApiKey.remove();
      if (unmountedRef.current) return;
      if (!result.ok) {
        setNvdMsg({ text: result.error ?? "Failed to remove NVD API key.", type: "error" });
      } else {
        setNvdHasKey(false);
        setNvdMaskedKey("");
        setNvdKeyInput("");
        setNvdEditing(false);
        setNvdMsg({ text: "NVD API key removed.", type: "success" });
      }
    } catch {
      if (unmountedRef.current) return;
      setNvdMsg({ text: "Failed to remove NVD API key.", type: "error" });
    } finally {
      if (!unmountedRef.current) setNvdBusy(false);
    }
  };

  const openDeleteOutdatedDataConfirmation = async () => {
    setClearVulnerabilityHistory(false);
    setConfirmDeleteOutdatedData(true);
    setOutdatedDataPreview(null);
    setOutdatedDataMessage(null);
    setLoadingOutdatedDataPreview(true);
    try {
      const result = await ScansHandler.getOutdatedDataPreview();
      if (unmountedRef.current) return;
      if (result.ok) {
        setOutdatedDataPreview(result.preview ?? null);
      } else {
        setConfirmDeleteOutdatedData(false);
        setOutdatedDataMessage({ text: result.error ?? "Failed to load outdated data.", type: "error" });
      }
    } catch {
      if (!unmountedRef.current) {
        setConfirmDeleteOutdatedData(false);
        setOutdatedDataMessage({ text: "Failed to load outdated data.", type: "error" });
      }
    } finally {
      if (!unmountedRef.current) setLoadingOutdatedDataPreview(false);
    }
  };

  const handleDeleteOutdatedData = async () => {
    if (loadingOutdatedDataPreview || !outdatedDataPreview) return;
    setConfirmDeleteOutdatedData(false);
    setDeletingOutdatedData(true);
    setOutdatedDataMessage(null);
    onLoadingMessage?.("Deleting outdated data...");
    let refreshStarted = false;
    try {
      const result = await ScansHandler.deleteOutdatedData(outdatedDataPreview.candidate_ids, clearVulnerabilityHistory);
      if (unmountedRef.current) return;
      if (!result.ok) {
        setOutdatedDataMessage({ text: result.error ?? "Failed to delete outdated data.", type: "error" });
        return;
      }
      setOutdatedDataPreview(null);
      setOutdatedDataMessage({
        text: clearVulnerabilityHistory
          ? `Outdated data removed from every project and variant. ${result.summary?.vulnerability_history_deleted ?? 0} vulnerability history rows cleared.`
          : "Outdated data removed from every project and variant.",
        type: "success",
      });
      onDataChanged?.("Removing outdated data...");
      refreshStarted = Boolean(onDataChanged);
    } catch {
      if (!unmountedRef.current) setOutdatedDataMessage({ text: "Failed to delete outdated data.", type: "error" });
    } finally {
      if (!unmountedRef.current) {
        setDeletingOutdatedData(false);
        if (!refreshStarted) onLoadingMessage?.(null);
      }
    }
  };

  const openAdditionalCleanupConfirmation = async (kind: AdditionalCleanup["kind"]) => {
    setAdditionalCleanupBusy(true);
    setOutdatedDataMessage(null);
    try {
      if (kind === "empty-scans") {
        const result = await ScansHandler.getEmptyScansPreview();
        if (unmountedRef.current) return;
        if (!result.ok) setOutdatedDataMessage({ text: result.error ?? "Failed to load cleanup preview.", type: "error" });
        else if (!result.scans?.length) setOutdatedDataMessage({ text: "No empty scans were found.", type: "success" });
        else setPendingCleanup({ kind, scans: result.scans });
      } else {
        const result = await ScansHandler.getOrphanedVulnerabilitiesPreview();
        if (unmountedRef.current) return;
        if (!result.ok) setOutdatedDataMessage({ text: result.error ?? "Failed to load cleanup preview.", type: "error" });
        else if (!result.vulnerabilities?.length) setOutdatedDataMessage({ text: "No orphaned CVEs were found.", type: "success" });
        else setPendingCleanup({ kind, vulnerabilities: result.vulnerabilities });
      }
    } catch {
      if (!unmountedRef.current) setOutdatedDataMessage({ text: "Failed to load cleanup preview.", type: "error" });
    } finally {
      if (!unmountedRef.current) setAdditionalCleanupBusy(false);
    }
  };

  const handleAdditionalCleanup = async () => {
    if (!pendingCleanup) return;
    const cleanup = pendingCleanup;
    setPendingCleanup(null);
    setAdditionalCleanupBusy(true);
    setOutdatedDataMessage(null);
    onLoadingMessage?.(cleanup.kind === "empty-scans" ? "Deleting empty scans..." : "Deleting orphaned CVEs...");
    let refreshStarted = false;
    try {
      const result = cleanup.kind === "empty-scans"
        ? await ScansHandler.deleteEmptyScans(cleanup.scans.map((scan) => scan.id))
        : await ScansHandler.deleteOrphanedVulnerabilities(cleanup.vulnerabilities.map((vulnerability) => vulnerability.id));
      if (unmountedRef.current) return;
      if (!result.ok) {
        setOutdatedDataMessage({ text: result.error ?? "Cleanup failed.", type: "error" });
        return;
      }
      setOutdatedDataMessage({
        text: cleanup.kind === "empty-scans"
          ? `${result.count ?? 0} empty scan${result.count === 1 ? "" : "s"} deleted.`
          : `${result.count ?? 0} orphaned CVE${result.count === 1 ? "" : "s"} and their assessments deleted.`,
        type: "success",
      });
      onDataChanged?.("Refreshing data...");
      refreshStarted = Boolean(onDataChanged);
    } catch {
      if (!unmountedRef.current) setOutdatedDataMessage({ text: "Cleanup failed.", type: "error" });
    } finally {
      if (!unmountedRef.current) {
        setAdditionalCleanupBusy(false);
        if (!refreshStarted) onLoadingMessage?.(null);
      }
    }
  };

  // ---- Manage Projects ----
  // Sidebar item being renamed in place: "project:<id>" or "variant:<id>".
  const [renamingKey, setRenamingKey] = useState<string | null>(null);
  const [confirmDeleteProject, setConfirmDeleteProject] = useState(false);
  const [deleteProjectBusy, setDeleteProjectBusy] = useState(false);
  const [deleteProjectMsg, setDeleteProjectMsg] = useState<FeedbackMsg>(null);

  // Rejects on failure so the inline input stays open with the error.
  const renameProject = async (projectId: string, name: string) => {
    const updated = await Projects.rename(projectId, name);
    setProjects((current) => current.map((p) => (p.id === updated.id ? { ...p, name: updated.name } : p)));
    loadProjects();
    onDataChanged?.("Renaming project...");
  };

  // Only Projects.create failures reject: a failed list reload must not make
  // the user retry (and hit a duplicate name) for a project that now exists.
  const createProject = async (name: string) => {
    const submitKey = locationKeyRef.current;
    const created = await Projects.create(name);
    const seq = ++projectListSeqRef.current;
    try {
      const list = await Projects.list();
      if (seq === projectListSeqRef.current) {
        setProjects(list);
        setProjectsLoaded(true);
        setProjectsLoadFailed(false);
      } else {
        setProjects((current) => current.some((p) => p.id === created.id) ? current : [...current, created]);
      }
    } catch {
      setProjects((current) => current.some((p) => p.id === created.id) ? current : [...current, created]);
    }
    // Don't pull the user back if they left Settings or moved elsewhere meanwhile.
    if (!unmountedRef.current && locationKeyRef.current === submitKey) {
      navigate(settingsProjectPath(created.id), {
        state: { settingsFlash: `Project "${created.name}" created.` } satisfies SettingsNavState,
      });
    }
    onDataChanged?.("Creating project...");
  };

  const handleDeleteProject = async () => {
    const targetId = selectedProjectId;
    if (!targetId || deleteProjectBusy) return;
    setDeleteProjectBusy(true);
    setDeleteProjectMsg(null);
    try {
      await Projects.delete(targetId);
      setConfirmDeleteProject(false);
      loadProjects();
      if (routeIdsRef.current.projectId === targetId) navigate(ROUTES.settings);
      onDataChanged?.("Deleting project...");
    } catch (e: any) {
      if (routeIdsRef.current.projectId === targetId) setDeleteProjectMsg({ text: e.message, type: "error" });
      setConfirmDeleteProject(false);
    } finally {
      setDeleteProjectBusy(false);
    }
  };

  // ---- Manage Variants ----
  const [pendingDeleteVariant, setPendingDeleteVariant] =
    useState<{ projectId: string; id: string; name: string } | null>(null);
  const [deleteVariantBusy, setDeleteVariantBusy] = useState(false);
  const [deleteVariantMsg, setDeleteVariantMsg] = useState<FeedbackMsg>(null);

  // Keeps the sidebar tree and the project page's Variants list in sync with variant changes
  const reloadProjectVariants = useCallback((projectId: string) => {
    if (!projectId) return;
    const seq = nextRequest(variantRequestSeqRef.current, projectId);
    Variants.list(projectId)
      .then((list) => {
        if (variantRequestSeqRef.current[projectId] === seq) setProjectVariants((prev) => ({ ...prev, [projectId]: list }));
      })
      .catch(() => {});
  }, []);

  // Rejects on failure so the inline input stays open with the error.
  const renameVariant = async (projectId: string, variantId: string, name: string) => {
    const updated = await Variants.rename(variantId, name);
    setProjectVariants((prev) => ({
      ...prev,
      [projectId]: (prev[projectId] ?? []).map((v) => (v.id === updated.id ? { ...v, name: updated.name } : v)),
    }));
    reloadProjectVariants(projectId);
    onDataChanged?.("Renaming variant...");
  };

  // Only Variants.create failures reject; see createProject.
  const createVariant = async (projectId: string, name: string) => {
    const submitKey = locationKeyRef.current;
    const created = await Variants.create(projectId, name);
    const seq = nextRequest(variantRequestSeqRef.current, projectId);
    try {
      const list = await Variants.list(projectId);
      if (variantRequestSeqRef.current[projectId] === seq) setProjectVariants((prev) => ({ ...prev, [projectId]: list }));
    } catch {
      setProjectVariants((prev) => {
        const current = prev[projectId] ?? [];
        return { ...prev, [projectId]: current.some((v) => v.id === created.id) ? current : [...current, created] };
      });
    }
    // Don't pull the user back if they left Settings or moved elsewhere meanwhile.
    if (!unmountedRef.current && locationKeyRef.current === submitKey) {
      navigate(settingsVariantPath(projectId, created.id), {
        state: { settingsFlash: `Variant "${created.name}" created.` } satisfies SettingsNavState,
      });
    }
    onDataChanged?.("Creating variant...");
  };

  const handleDeleteVariant = async () => {
    if (!pendingDeleteVariant || deleteVariantBusy) return;
    const { projectId: deletedProjectId, id: deletedId } = pendingDeleteVariant;
    setDeleteVariantBusy(true);
    setDeleteVariantMsg(null);
    try {
      await Variants.delete(deletedId);
      setPendingDeleteVariant(null);
      reloadProjectVariants(deletedProjectId);
      onDataChanged?.("Deleting variant...");
    } catch (e: any) {
      setDeleteVariantMsg({ text: e.message, type: "error" });
      setPendingDeleteVariant(null);
    } finally {
      setDeleteVariantBusy(false);
    }
  };

  // ---- Import SBOM (scoped to the variant selected in the Variants tab) ----
  const [importFiles, setImportFiles] = useState<File[]>([]);
  const [importBusy, setImportBusy] = useState(false);
  const [importMsg, setImportMsg] = useState<string | null>(null);

  const handleFileSelected = (index: number, file: File | null) => {
    setImportMsg(null);
    if (!file) return;
    setImportFiles((prev) => {
      const next = [...prev];
      next[index] = file;
      return next;
    });
  };

  const handleRemoveFile = (index: number) => {
    setImportFiles((prev) => prev.filter((_, i) => i !== index));
    setImportMsg(null);
  };

  const handleUploadSBOM = async () => {
    const targetVariantId = selectedVariantId;
    if (!selectedProjectId || !targetVariantId || importFiles.length === 0) return;
    const isStillSelected = () => routeIdsRef.current.variantId === targetVariantId;
    setImportBusy(true);
    setImportMsg(null);
    const count = importFiles.length;
    onLoadingMessage?.(`Uploading ${count} file${count > 1 ? "s" : ""}...`);
    try {
      const result = await Variants.uploadSBOM(
        selectedProjectId,
        targetVariantId,
        importFiles,
      );
      if (unmountedRef.current) return;
      onLoadingMessage?.("Processing SBOM...");
      const controller = new AbortController();
      uploadWaitRef.current = controller;
      const operation = await waitForOperation(result.op_id, current => {
        if (!unmountedRef.current) onLoadingMessage?.(current.progress.message || "Processing SBOM...");
      }, controller.signal);
      if (unmountedRef.current) return;
      if (operation.status === "done") {
        if (isStillSelected()) setImportFiles([]);
        onDataChanged?.("Importing SBOM...");
      } else if (isStillSelected()) {
        setImportMsg(operation.error || operation.progress.message || "SBOM import did not complete.");
      }
    } catch (e: any) {
      if (!unmountedRef.current && isStillSelected()) setImportMsg(e.message);
    } finally {
      uploadWaitRef.current = null;
      if (!unmountedRef.current) {
        onLoadingMessage?.(null);
        setImportBusy(false);
      }
    }
  };

  // ---- Project / variant in scope, resolved from the URL ----
  const contextProject = projects.find((p) => p.id === selectedProjectId);
  const contextVariants: Variant[] | undefined = projectVariants[selectedProjectId];
  const contextVariant = contextVariants?.find((v) => v.id === selectedVariantId);
  const notFound =
    route.kind === "unknown" ||
    (projectsLoaded && !!selectedProjectId && !contextProject) ||
    (route.kind === "variant" && !!contextProject && contextVariants !== undefined && !contextVariant);
  const contextLoading =
    !!selectedProjectId && (!projectsLoaded || (route.kind === "variant" && contextVariants === undefined));
  let contextLoadError: string | null = null;
  if (contextLoading) {
    if (!projectsLoaded) {
      if (projectsLoadFailed) contextLoadError = "Could not load projects.";
    } else if (variantLoadFailedIds.has(selectedProjectId)) {
      contextLoadError = "Could not load variants.";
    }
  }

  useEffect(() => {
    setDeleteProjectMsg(null);
    setDeleteVariantMsg(null);
    setImportFiles([]);
    setImportMsg(null);
    setConfirmDeleteProject(false);
    setPendingDeleteVariant(null);
    setOpenAddKey(null);
  }, [route.kind, selectedProjectId, selectedVariantId]);

  // One-shot navigation state (flash, openNewProject) is moved out of history so
  // back/forward cannot replay it; the flash stays visible while the URL remains
  // the page it was created for. Declared after the clearing effect above so
  // opening the New Project input wins on the same navigation.
  const [flash, setFlash] = useState<{ message: string; pathname: string } | null>(null);
  useEffect(() => {
    const message = navState?.settingsFlash;
    if (message) setFlash({ message, pathname: location.pathname });
    else setFlash((current) => (current?.pathname === location.pathname ? current : null));
    if (navState?.openNewProject) setOpenAddKey("project");
    if (navState && (message || navState.openNewProject)) {
      const { settingsFlash: _flash, openNewProject: _open, ...rest } = navState;
      navigate(
        { pathname: location.pathname, search: location.search, hash: location.hash },
        { replace: true, state: Object.keys(rest).length ? rest : null },
      );
    }
  }, [location.key]); // eslint-disable-line react-hooks/exhaustive-deps

  if (notFound) return <NotFound />;

  // ---- Breadcrumb / title context, driven by the route ----
  const crumbs: { label: string; to?: string }[] = [];
  let pageTitle = "General Settings";
  let pageTag: { label: string; tone: "cyan" | "violet" } | null = null;
  if (route.kind === "project" || route.kind === "variant") {
    crumbs.push({ label: "Settings", to: ROUTES.settings });
    if (route.kind === "project") {
      pageTitle = contextProject?.name ?? "";
      crumbs.push({ label: pageTitle });
      pageTag = { label: "Project", tone: "cyan" };
    } else {
      crumbs.push({ label: contextProject?.name ?? "", to: settingsProjectPath(route.projectId) });
      pageTitle = contextVariant?.name ?? "";
      crumbs.push({ label: pageTitle });
      pageTag = { label: "Variant", tone: "violet" };
    }
  } else if (route.kind === "transfer") {
    crumbs.push({ label: "Settings" }, { label: "Transfer" });
    pageTitle = "Transfer Assessments";
  } else if (route.kind === "custom-export") {
    crumbs.push({ label: "Settings" }, { label: "Custom reports & assets" });
    pageTitle = "Custom reports & assets";
  } else {
    crumbs.push({ label: "Settings" }, { label: "General Settings" });
  }
  const sidebarIconClass = "h-4 w-4 shrink-0 text-cyan-300";

  return (
    <div className="w-full">
      <div className="grid items-start gap-6 xl:grid-cols-[17.5rem_minmax(0,1fr)]">
        <aside className="overflow-hidden rounded-[14px] border border-white/[0.06] bg-zinc-700 shadow-[0_1px_2px_rgba(0,0,0,0.35),0_8px_24px_-12px_rgba(0,0,0,0.5)] xl:sticky xl:top-4">
          <div className="border-b border-white/10 px-4 py-3">
            <span className={settingsOverlineClass}>Settings</span>
          </div>
          <nav aria-label="Settings navigation" className="p-2">
            <div className="space-y-0.5">
              <button
                type="button"
                onClick={() => navigate(ROUTES.settings)}
                aria-current={route.kind === "general" ? "page" : undefined}
                className={settingsNavItemClass(route.kind === "general")}
              >
                <SlidersHorizontal className={sidebarIconClass} aria-hidden="true" />
                General Settings
              </button>
              <button
                type="button"
                onClick={() => navigate(SETTINGS_PATHS.transfer)}
                aria-current={route.kind === "transfer" ? "page" : undefined}
                className={settingsNavItemClass(route.kind === "transfer")}
              >
                <ArrowLeftRight className={sidebarIconClass} aria-hidden="true" />
                Transfer Assessments
              </button>
              <button
                type="button"
                onClick={() => navigate(SETTINGS_PATHS.customExport)}
                aria-current={route.kind === "custom-export" ? "page" : undefined}
                className={settingsNavItemClass(route.kind === "custom-export")}
              >
                <FileText className={sidebarIconClass} aria-hidden="true" />
                Custom reports &amp; assets
              </button>
            </div>

            <div className="mx-1 my-3 border-t border-white/10" />
            <div className="px-3 pb-2">
              <span className={settingsOverlineClass}>Projects</span>
            </div>

            <div className="space-y-0.5">
              {projects.map((project) => {
                const variants = projectVariants[project.id] ?? [];
                const isExpanded = expandedProjectIds.has(project.id);
                const isSelected = route.kind === "project" && selectedProjectId === project.id;

                return (
                  <div key={project.id}>
                    <div className={settingsTreeRowClass(isSelected)}>
                      <button
                        type="button"
                        onClick={() => toggleProject(project.id)}
                        className={`flex h-9 w-8 shrink-0 items-center justify-center text-neutral-400 hover:text-neutral-100 ${settingsTreeButtonClass}`}
                        aria-label={`${isExpanded ? "Collapse" : "Expand"} ${project.name}`}
                        aria-expanded={isExpanded}
                      >
                        {isExpanded
                          ? <ChevronDown size={16} aria-hidden="true" />
                          : <ChevronRight size={16} aria-hidden="true" />}
                      </button>
                      {renamingKey === `project:${project.id}` ? (
                        <InlineRenameInput
                          initialName={project.name}
                          onSubmit={(name) => renameProject(project.id, name)}
                          onClose={() => setRenamingKey(null)}
                          inputAriaLabel={`Rename project ${project.name}`}
                          submitAriaLabel="Save project name"
                          className="min-w-0 flex-1 py-1 pr-1"
                        />
                      ) : (
                        <>
                          <button
                            type="button"
                            onClick={() => navigate(settingsProjectPath(project.id))}
                            onDoubleClick={() => setRenamingKey(`project:${project.id}`)}
                            aria-current={isSelected ? "page" : undefined}
                            className={`flex min-w-0 flex-1 items-center gap-2 py-2 pr-1 text-left text-[14px] font-medium text-neutral-100 ${settingsTreeButtonClass}`}
                          >
                            <Folder size={16} className="shrink-0 text-cyan-300" aria-hidden="true" />
                            <span className="truncate">{project.name}</span>
                            <span className={settingsCountPillClass}>{variants.length}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => setRenamingKey(`project:${project.id}`)}
                            className={settingsRenameButtonClass}
                            aria-label={`Rename project ${project.name}`}
                            title="Rename project"
                          >
                            <Pencil size={14} aria-hidden="true" />
                          </button>
                        </>
                      )}
                    </div>
                    {isExpanded && (
                      <div className="ml-4 border-l border-white/10 pb-1 pl-2">
                        {variants.map((variant) => {
                          const isVariantSelected =
                            route.kind === "variant" && selectedProjectId === project.id && selectedVariantId === variant.id;
                          if (renamingKey === `variant:${variant.id}`) {
                            return (
                              <InlineRenameInput
                                key={variant.id}
                                initialName={variant.name}
                                onSubmit={(name) => renameVariant(project.id, variant.id, name)}
                                onClose={() => setRenamingKey(null)}
                                inputAriaLabel={`Rename variant ${variant.name}`}
                                submitAriaLabel="Save variant name"
                                className="mt-1 px-1"
                              />
                            );
                          }
                          return (
                          <div key={variant.id} className={settingsVariantRowClass(isVariantSelected)}>
                            <button
                              type="button"
                              onClick={() => navigate(settingsVariantPath(project.id, variant.id))}
                              onDoubleClick={() => setRenamingKey(`variant:${variant.id}`)}
                              aria-current={isVariantSelected ? "page" : undefined}
                              className={`flex min-w-0 flex-1 items-center gap-2.5 py-1.5 pl-3 pr-1 text-left text-[14px] ${settingsTreeButtonClass}`}
                            >
                              <span className="h-2 w-2 shrink-0 rounded-full bg-violet-400" aria-hidden="true" />
                              <span className="truncate">{variant.name}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setRenamingKey(`variant:${variant.id}`)}
                              className={settingsRenameButtonClass}
                              aria-label={`Rename variant ${variant.name}`}
                              title="Rename variant"
                            >
                              <Pencil size={14} aria-hidden="true" />
                            </button>
                          </div>
                          );
                        })}
                        <InlineAddInput
                          isOpen={openAddKey === `tree-variant:${project.id}`}
                          onOpenChange={(open) => setOpenAddKey(open ? `tree-variant:${project.id}` : null)}
                          onSubmit={(name) => createVariant(project.id, name)}
                          inputAriaLabel="New variant name"
                          submitAriaLabel="Create variant"
                          placeholder="New variant name"
                          buttonClassName={`mt-1 ${settingsDashedButtonClass}`}
                          className="mt-1"
                        >
                          <Plus size={14} aria-hidden="true" />
                          Add variant…
                        </InlineAddInput>
                      </div>
                    )}
                  </div>
                );
              })}
              <InlineAddInput
                isOpen={openAddKey === "project"}
                onOpenChange={(open) => setOpenAddKey(open ? "project" : null)}
                onSubmit={createProject}
                inputAriaLabel="New project name"
                submitAriaLabel="Create project"
                placeholder="New project name"
                buttonClassName={`mt-2 ${settingsDashedButtonClass}`}
                className="mt-2"
              >
                <Plus size={14} aria-hidden="true" />
                New Project
              </InlineAddInput>
            </div>
          </nav>
        </aside>

        <main className="min-w-0 space-y-5">
          {flash && (
            <MessageBanner
              type="success"
              message={flash.message}
              isVisible={true}
              onClose={() => setFlash(null)}
            />
          )}
          {contextLoadError ? (
            <p role="alert" className="flex items-center gap-2 text-[14px] text-red-300">
              <AlertTriangle size={16} aria-hidden="true" />
              {contextLoadError}
            </p>
          ) : contextLoading ? (
            <div aria-busy="true" className="flex items-center gap-2 text-[14px] text-neutral-300">
              <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
              Loading…
            </div>
          ) : (
          <>
          <header>
            <p className="text-[13px] text-neutral-400">
              {crumbs.map((crumb, index) => (
                <span key={index}>
                  {index > 0 && <span aria-hidden="true" className="mx-1.5 text-neutral-500">›</span>}
                  {crumb.to ? (
                    <button
                      type="button"
                      aria-label={`Go to ${crumb.label}`}
                      onClick={() => navigate(crumb.to!)}
                      className="rounded text-neutral-300 underline decoration-neutral-500 underline-offset-2 hover:text-cyan-200 hover:decoration-cyan-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    >
                      {crumb.label}
                    </button>
                  ) : crumb.label}
                </span>
              ))}
            </p>
            <h1 className="mt-1 flex items-center gap-3 text-[20px] font-bold leading-7 text-neutral-50">
              {pageTitle}
              {pageTag && <span className={pageTagClass(pageTag.tone)}>{pageTag.label}</span>}
            </h1>
            {route.kind === "custom-export" && (
              <p className="mt-1 text-[14px] text-neutral-300">Upload report templates and the image assets used by those templates.</p>
            )}
          </header>

        {/* ======== General Settings tab ======== */}
        {route.kind === "general" && (
        <>
        {/* ======== Report Metadata ======== */}
        <SettingsCard icon={<FileText size={18} strokeWidth={2} />} title="Report Metadata" headingId="settings-heading-report-metadata">
          <div className="grid gap-x-6 gap-y-4 md:grid-cols-2">
            <div>
              <label htmlFor="product-name" className={fieldLabelClass}>
                Product name<span className={envHintClass}>PRODUCT_NAME</span>
              </label>
              <input
                id="product-name"
                type="text"
                value={configForm.product_name}
                onChange={(e) => {
                  setConfigForm((prev) => ({ ...prev, product_name: e.target.value }));
                  setConfigError(null);
                  setConfigSaved(null);
                }}
                placeholder="Product name embedded in reports and SBOMs"
                className={inputClass}
              />
            </div>

            <div ref={authorHintRef}>
              <div className="mb-1.5 flex items-center gap-1.5">
                <label htmlFor="author-name" className={fieldLabelClass + " !mb-0"}>
                  Author name<span className={envHintClass}>AUTHOR_NAME</span>
                </label>
                <div className="relative">
                  <button
                    type="button"
                    aria-label="Author name helper"
                    title="Show author name hint"
                    className="flex h-5 w-5 items-center justify-center rounded-full text-cyan-300 transition-colors hover:text-cyan-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sfl-light"
                    onClick={() => setShowAuthorHint((current) => !current)}
                  >
                    <CircleHelp size={15} aria-hidden="true" />
                  </button>
                  {showAuthorHint && (
                    <div
                      role="tooltip"
                      className="absolute left-0 top-full z-50 mt-1.5 w-[360px] rounded-[12px] border border-white/10 bg-neutral-900 p-3 text-left text-[13px] shadow-[0_16px_40px_-12px_rgba(0,0,0,0.7)]"
                      onClick={(event) => event.stopPropagation()}
                    >
                      <h3 className="mb-1.5 text-[14px] font-semibold text-neutral-50">Author Name</h3>
                      <div className="space-y-1 text-neutral-300">
                        <p>Identifies the person or organization responsible for the report metadata.</p>
                        <p>Also defines the author of custom CVE data entries.</p>
                      </div>
                    </div>
                  )}
                </div>
              </div>
              <input
                id="author-name"
                type="text"
                value={configForm.author_name}
                onChange={(e) => {
                  setConfigForm((prev) => ({ ...prev, author_name: e.target.value }));
                  setConfigError(null);
                  setConfigSaved(null);
                }}
                placeholder="Author/company name embedded in reports"
                className={inputClass}
              />
            </div>

            <div>
              <label htmlFor="client-name" className={fieldLabelClass}>
                Client name<span className={envHintClass}>CLIENT_NAME</span>
              </label>
              <input
                id="client-name"
                type="text"
                value={configForm.client_name}
                onChange={(e) => {
                  setConfigForm((prev) => ({ ...prev, client_name: e.target.value }));
                  setConfigError(null);
                  setConfigSaved(null);
                }}
                placeholder="Customer company name (optional)"
                className={inputClass}
              />
            </div>

            <div>
              <label htmlFor="contact-email" className={fieldLabelClass}>
                Contact email<span className={envHintClass}>CONTACT_EMAIL</span>
              </label>
              <input
                id="contact-email"
                type="email"
                value={configForm.contact_email}
                onChange={(e) => {
                  setConfigForm((prev) => ({ ...prev, contact_email: e.target.value }));
                  setConfigError(null);
                  setConfigSaved(null);
                }}
                placeholder="Contact email embedded in reports"
                className={inputClass}
              />
            </div>
          </div>

          <div className="mt-5 flex flex-wrap items-center gap-3">
            <button
              onClick={handleSaveConfig}
              disabled={configBusy}
              className={primaryButtonClass}
            >
              {configBusy
                ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                : <Check size={16} aria-hidden="true" />}
              Save
            </button>
            {configSaved && (
              <span className="flex items-center gap-1.5 text-[13px] text-emerald-300">
                <Check size={14} aria-hidden="true" />
                {configSaved}
              </span>
            )}
            {configError && (
              <span className="flex items-center gap-1.5 text-[13px] text-red-300">
                <AlertTriangle size={14} aria-hidden="true" />
                {configError}
              </span>
            )}
          </div>
        </SettingsCard>

        <div className="grid items-stretch gap-5 xl:grid-cols-2">
        {/* ======== NVD API Key ======== */}
        <SettingsCard
          icon={<KeyRound size={18} strokeWidth={2} />}
          title="NVD API Key"
          headingId="settings-heading-nvd"
          actions={nvdHasKey ? <Badge tone="green" dot="bg-emerald-400">Configured</Badge> : undefined}
        >
          <div className="space-y-4">
            <p id="nvd-key-description" className="text-[14px] leading-6 text-neutral-300">
              An NVD API key increases the rate limit for vulnerability enrichment from 5 to 50 requests per 30 seconds
              when using NVD REST API mode. Required only when NVD data source is set to <strong className="text-neutral-100">NVD REST API</strong>.{' '}
              <a
                className="text-sfl-link underline underline-offset-2 hover:text-cyan-200"
                href="https://nvd.nist.gov/developers/request-an-api-key"
                target="_blank"
                rel="noopener noreferrer"
              >
                nvd.nist.gov
              </a>
            </p>
            {nvdMsg && (
              <div className={`flex items-center gap-2 rounded-[10px] border px-3 py-2 text-[13px] ${nvdMsg.type === "success" ? "border-emerald-500/30 bg-emerald-950/40 text-emerald-200" : "border-red-500/30 bg-red-950/40 text-red-200"}`}>
                {nvdMsg.type === "success"
                  ? <Check size={14} className="shrink-0" aria-hidden="true" />
                  : <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />}
                {nvdMsg.text}
              </div>
            )}
            {nvdHasKey && !nvdEditing ? (
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-[14px] text-neutral-200">NVD API key:</span>
                <code className="rounded-[8px] bg-zinc-800 px-2.5 py-1 font-mono text-[13px] text-neutral-100">{nvdMaskedKey}</code>
                <button
                  type="button"
                  onClick={() => { setNvdEditing(true); setNvdMsg(null); }}
                  disabled={nvdBusy}
                  className={primaryButtonClass}
                >
                  Change
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRemoveNvdKey(true)}
                  disabled={nvdBusy}
                  className={dangerOutlineButtonClass}
                >
                  Remove
                </button>
              </div>
            ) : (
              <div>
                <label htmlFor="nvd-api-key-input" className={fieldLabelClass}>
                  {nvdEditing ? "New API Key" : "API Key"}
                </label>
                <input
                  id="nvd-api-key-input"
                  type="password"
                  value={nvdKeyInput}
                  onChange={(e) => setNvdKeyInput(e.target.value)}
                  placeholder="Paste your NVD API key..."
                  className={inputClass}
                  disabled={nvdBusy}
                  aria-describedby="nvd-key-description"
                />
                <div className="mt-3 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleSaveNvdKey}
                    disabled={nvdBusy || !nvdKeyInput.trim()}
                    className={primaryButtonClass}
                    aria-busy={nvdBusy}
                  >
                    {nvdBusy
                      ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                      : <Check size={16} aria-hidden="true" />}
                    Save key
                  </button>
                  {nvdEditing && (
                    <button
                      type="button"
                      onClick={() => { setNvdEditing(false); setNvdKeyInput(""); setNvdMsg(null); }}
                      disabled={nvdBusy}
                      className={outlineButtonClass}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </SettingsCard>

        {/* ======== Grype Scanner ======== */}
        <SettingsCard icon={<Bug size={18} strokeWidth={2} />} title="Grype Scanner" headingId="settings-heading-grype">
          <div className="space-y-4">
            {/* ---- GRYPE_MEMLIMIT ---- */}
            <div>
              <label htmlFor="grype-memlimit-input" className={fieldLabelClass + " !mb-1"}>
                Memory limit<span className={envHintClass}>GRYPE_MEMLIMIT</span>
              </label>
              <p className="text-[14px] leading-6 text-neutral-300">
                Caps the RAM used by the Grype binary via Go's soft memory limit (<code className={codeChipClass}>GOMEMLIMIT</code>).
                Leave blank to use the auto-default: <strong className="text-neutral-100">~80 % of the container/cgroup memory limit</strong>,
                which prevents OOM kills in CI without any configuration.
                Set to <code className={codeChipClass}>off</code> to disable the cap entirely.
              </p>
              <input
                id="grype-memlimit-input"
                type="text"
                value={grypeMemlimitInput}
                onChange={(e) => { setGrypeMemlimitInput(e.target.value); setGrypeMemlimitMsg(null); }}
                placeholder="auto (leave blank) · e.g. 4GiB · 512MiB · 1073741824 · off"
                className={`${inputClass} mt-3 font-mono text-[13px]`}
                disabled={grypeMemlimitBusy}
                autoComplete="off"
                spellCheck={false}
                aria-describedby="grype-memlimit-hint"
              />
              <p id="grype-memlimit-hint" className={fieldHintClass + " leading-5"}>
                Valid values: Go memory strings (<code className={codeChipClass}>4GiB</code>,{" "}
                <code className={codeChipClass}>512MiB</code>,{" "}
                <code className={codeChipClass}>1073741824</code>),{" "}
                <code className={codeChipClass}>off</code> / <code className={codeChipClass}>disabled</code> to remove the cap,
                or blank to restore the auto-default.
              </p>
            </div>

            {/* ---- Feedback ---- */}
            {grypeMemlimitMsg && (
              <MessageBanner
                type={grypeMemlimitMsg.type}
                message={grypeMemlimitMsg.text}
                isVisible={true}
                onClose={() => setGrypeMemlimitMsg(null)}
              />
            )}

            {/* ---- Submit ---- */}
            <button
              onClick={handleSaveGrypeSetting}
              disabled={grypeMemlimitBusy}
              className={primaryButtonClass}
              aria-busy={grypeMemlimitBusy}
            >
              {grypeMemlimitBusy
                ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                : <Check size={16} aria-hidden="true" />}
              Save
            </button>
          </div>
        </SettingsCard>
        </div>

        <NativePackageSettings />

        <SettingsCard
          icon={<Trash2 size={18} strokeWidth={2} />}
          iconTone="red"
          title="Data Maintenance"
          headingId="settings-heading-outdated-data"
          busy={maintenanceBusy}
        >
          <div className="space-y-4">
            <p className="text-[14px] text-neutral-300">Permanently remove redundant or unreferenced records across every project and variant.</p>
            {outdatedDataMessage && (
              <MessageBanner type={outdatedDataMessage.type} message={outdatedDataMessage.text} isVisible={true} onClose={() => setOutdatedDataMessage(null)} />
            )}
            {maintenanceStatus && (
              <div role="status" aria-live="polite" className="flex items-center gap-2 text-[14px] font-medium text-cyan-200">
                <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                <span>Maintenance Scan</span>
                <span className="text-neutral-400">{maintenanceStatus}</span>
              </div>
            )}
            <div className="flex flex-wrap gap-3">
              <button type="button" onClick={openDeleteOutdatedDataConfirmation} disabled={maintenanceBusy} className={dangerOutlineButtonClass}>
                <Trash2 size={16} aria-hidden="true" /> Analyze outdated data
              </button>
              <button type="button" onClick={() => openAdditionalCleanupConfirmation("empty-scans")} disabled={maintenanceBusy} className={dangerOutlineButtonClass}>
                <Trash2 size={16} aria-hidden="true" /> Analyze empty scans
              </button>
              <button type="button" onClick={() => openAdditionalCleanupConfirmation("orphaned-vulnerabilities")} disabled={maintenanceBusy} className={dangerOutlineButtonClass}>
                <Trash2 size={16} aria-hidden="true" /> Analyze orphaned CVEs
              </button>
            </div>
          </div>
        </SettingsCard>

        </>)
        }

        {/* ======== Project page ======== */}
        {route.kind === "project" && contextProject && (
        <>
        {/* ======== Variants overview ======== */}
        <SettingsCard
          icon={<Layers size={18} strokeWidth={2} />}
          title={
            <span className="flex items-center gap-2">
              Variants
              <span aria-hidden="true" className={settingsCountPillClass.replace("ml-auto ", "")}>
                {(projectVariants[contextProject.id] ?? []).length}
              </span>
            </span>
          }
          headingId="settings-heading-project-variants"
          actions={
            <InlineAddInput
              isOpen={openAddKey === "page-variant"}
              onOpenChange={(open) => setOpenAddKey(open ? "page-variant" : null)}
              onSubmit={(name) => createVariant(contextProject.id, name)}
              inputAriaLabel="New variant name"
              submitAriaLabel="Create variant"
              placeholder="New variant name"
              buttonClassName={primaryButtonClass}
              className="w-64"
            >
              <Plus size={16} aria-hidden="true" />
              Add Variant
            </InlineAddInput>
          }
        >
          <div className="space-y-2">
            {deleteVariantMsg && (
              <MessageBanner
                type={deleteVariantMsg.type}
                message={deleteVariantMsg.text}
                isVisible={true}
                onClose={() => setDeleteVariantMsg(null)}
              />
            )}
            {(projectVariants[contextProject.id] ?? []).map((v) => (
              <div key={v.id} className={settingsListRowClass}>
                <span className="flex min-w-0 items-center gap-2.5">
                  <span className="h-2 w-2 shrink-0 rounded-full bg-violet-400" aria-hidden="true" />
                  <span className="truncate">{v.name}</span>
                </span>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    onClick={() => navigate(settingsVariantPath(contextProject.id, v.id))}
                    className={iconButtonClass}
                    aria-label={`Edit ${v.name}`}
                    title="Edit variant"
                  >
                    <SquarePen size={16} aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setPendingDeleteVariant({ projectId: contextProject.id, id: v.id, name: v.name })}
                    className={`${iconButtonClass} hover:!bg-red-950/60 hover:!text-red-300`}
                    aria-label={`Delete ${v.name}`}
                    title="Delete variant"
                  >
                    <Trash2 size={16} aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))}
            {(projectVariants[contextProject.id] ?? []).length === 0 && (
              <p className="text-[14px] text-neutral-400">No variants yet.</p>
            )}
          </div>
        </SettingsCard>

        {/* ======== Danger Zone ======== */}
        <SettingsCard
          icon={<Trash2 size={18} strokeWidth={2} />}
          tone="danger"
          title="Danger Zone"
          headingId="settings-heading-project-delete"
        >
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-4">
              <div className="min-w-[16rem] flex-1">
                <p className="text-[14px] font-semibold text-red-200">Delete Project</p>
                <p className="text-[13px] text-neutral-300">
                  Permanently removes <strong className="text-neutral-100">{contextProject.name}</strong> and all its variants.
                </p>
              </div>
              <button
                onClick={() => setConfirmDeleteProject(true)}
                className={dangerOutlineButtonClass}
              >
                <Trash2 size={16} aria-hidden="true" />
                Delete Project
              </button>
            </div>

            {/* -- Feedback -- */}
            {deleteProjectMsg && (
              <MessageBanner
                type={deleteProjectMsg.type}
                message={deleteProjectMsg.text}
                isVisible={true}
                onClose={() => setDeleteProjectMsg(null)}
              />
            )}
          </div>
        </SettingsCard>
        </>
        )}

        {route.kind === "transfer" && (
          <Transfer projectId={projectId} onDataChanged={onDataChanged} />
        )}

        {route.kind === "custom-export" && (
          <CustomExportContentManager />
        )}

        {/* ======== Variant page ======== */}
        {route.kind === "variant" && contextVariant && (
        <>
        {/* ======== Import SBOM ======== */}
        <SettingsCard icon={<Download size={18} strokeWidth={2} />} title="Import SBOM" headingId="settings-heading-import">
          <div className="space-y-4">
            <p className="text-[14px] text-neutral-300">
              Files are imported into <strong className="text-neutral-100">{contextVariant.name}</strong>.
            </p>

            {/* ---- File picker(s) ---- */}
            <div className="space-y-2">
              <label className={fieldLabelClass} id="sbom-files-label">SBOM Files</label>
              {importFiles.map((file, idx) => (
                <div key={idx} className={settingsListRowClass + " !py-1.5"}>
                  <span className="flex min-w-0 items-center gap-2.5">
                    <File size={16} className="shrink-0 text-cyan-300" aria-hidden="true" />
                    <span className="truncate font-mono text-[13px]">{file.name}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => handleRemoveFile(idx)}
                    disabled={importBusy}
                    className={`${iconButtonClass} hover:!text-red-300`}
                    aria-label={`Remove file ${file.name}`}
                  >
                    <X size={16} aria-hidden="true" />
                  </button>
                </div>
              ))}
              <FileInputButton
                key={importFiles.length}
                accept=".json,.jsonld,.spdx,.cdx,.xml,.tar,.tar.gz,.tgz,.tar.xz,.tar.zst"
                onChange={(e) => handleFileSelected(importFiles.length, e.target.files?.[0] ?? null)}
                disabled={importBusy}
                aria-labelledby="sbom-files-label"
                buttonLabel="Choose file"
                status="No file chosen"
                buttonClassName={outlineButtonClass}
              />
              <p className={fieldHintClass + " leading-5"}>
                Accepts JSON SBOMs (SPDX, CycloneDX, OpenVEX, Grype, Yocto), SPDX 3 JSON-LD
                (<code className={codeChipClass}>.jsonld</code>), or tar archives
                (<code className={codeChipClass}>.tar</code>, <code className={codeChipClass}>.tar.gz</code>, <code className={codeChipClass}>.tgz</code>, <code className={codeChipClass}>.tar.xz</code>, <code className={codeChipClass}>.tar.zst</code>)
                containing SPDX 2 JSON or SPDX 3 JSON-LD companion documents.
              </p>
            </div>

            {/* ---- Submit ---- */}
            <div className="space-y-3 border-t border-white/10 pt-4">
              <div className="flex justify-end">
                <button
                  onClick={handleUploadSBOM}
                  disabled={importBusy || importFiles.length === 0}
                  className={primaryButtonClass}
                  aria-busy={importBusy}
                >
                  {importBusy
                    ? <LoaderCircle size={16} className="animate-spin" aria-hidden="true" />
                    : <Download size={16} aria-hidden="true" />}
                  Import
                </button>
              </div>
              {importMsg && (
                <MessageBanner
                  type="error"
                  message={importMsg}
                  isVisible={true}
                  onClose={() => setImportMsg(null)}
                />
              )}
            </div>
          </div>
        </SettingsCard>

        </>
        )}
        </>
        )}
        </main>
      </div>


      {/* ======== Confirmation Modals ======== */}
      <ConfirmationModal
        isOpen={confirmDeleteProject}
        title="Delete Project"
        message={`Are you sure you want to delete "${contextProject?.name ?? "this project"}" and all its variants? This action cannot be undone.`}
        confirmText="Yes, delete"
        cancelText="Cancel"
        showTitleIcon={true}
        onConfirm={handleDeleteProject}
        onCancel={() => setConfirmDeleteProject(false)}
      />
      <ConfirmationModal
        isOpen={pendingDeleteVariant !== null}
        title="Delete Variant"
        message={`Are you sure you want to delete "${pendingDeleteVariant?.name ?? "this variant"}" and all its data? This action cannot be undone.`}
        confirmText="Yes, delete"
        cancelText="Cancel"
        showTitleIcon={true}
        onConfirm={handleDeleteVariant}
        onCancel={() => setPendingDeleteVariant(null)}
      />
      <ConfirmationModal
        isOpen={confirmRemoveNvdKey}
        title="Remove NVD API Key"
        message="Are you sure you want to remove the NVD API key? Vulnerability enrichment will fall back to the lower rate limit when using NVD REST API mode."
        confirmText="Remove"
        cancelText="Cancel"
        showTitleIcon={true}
        onConfirm={handleRemoveNvdKey}
        onCancel={() => setConfirmRemoveNvdKey(false)}
      />
      <ModalShell
        isOpen={pendingCleanup !== null}
        title={pendingCleanup?.kind === "empty-scans" ? "Delete Empty Scans" : "Delete Orphaned CVEs"}
        onClose={() => setPendingCleanup(null)}
        size="compact"
        footer={pendingCleanup ? (
          <ModalActions>
            <ModalButton onClick={() => setPendingCleanup(null)}>Cancel</ModalButton>
            <ModalButton variant="danger" onClick={handleAdditionalCleanup}>
              {pendingCleanup.kind === "empty-scans" ? "Delete empty scans" : "Delete orphaned CVEs"}
            </ModalButton>
          </ModalActions>
        ) : undefined}
      >
        {pendingCleanup?.kind === "empty-scans" ? (
          <div className="space-y-4">
            <p className="text-[14px] text-neutral-200">The following scans will be permanently deleted.</p>
            <ul className="max-h-[45vh] space-y-2 overflow-y-auto" aria-label="Empty scans deletion plan">
              {pendingCleanup.scans.map((scan) => (
                <li key={scan.id} className="rounded-[10px] border border-white/10 bg-white/[0.03] px-3 py-2.5 text-[14px] text-neutral-100">
                  <div className="font-semibold">{scan.project} / {scan.variant}</div>
                  <div className="mt-0.5 text-[13px] text-neutral-400">{scan.description || "No description"}</div>
                </li>
              ))}
            </ul>
          </div>
        ) : pendingCleanup ? (
          <div className="space-y-4">
            <p className="text-[14px] text-neutral-200">The following CVEs and their assessments will be permanently deleted.</p>
            <ul className="max-h-[45vh] space-y-2 overflow-y-auto" aria-label="Orphaned CVEs deletion plan">
              {pendingCleanup.vulnerabilities.map((vulnerability) => (
                <li key={vulnerability.id} className="rounded-[10px] border border-white/10 bg-white/[0.03] px-3 py-2.5 text-[14px] text-neutral-100">
                  <span className="font-mono text-sfl-link">{vulnerability.id}</span>{" "}
                  <span className="text-neutral-400">({vulnerability.assessments} assessments)</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </ModalShell>
      <ConfirmationModal
        isOpen={confirmDeleteOutdatedData}
        title="Delete Outdated Data"
        message={loadingOutdatedDataPreview ? "Loading deletion plan..." : outdatedDataPreview ? `Delete ${outdatedDataPreview.packages.length} outdated package records and ${outdatedDataPreview.assessments.length} outdated assessments?` : "No outdated data was found."}
        confirmText="Delete outdated data"
        cancelText="Cancel"
        showTitleIcon={true}
        onConfirm={handleDeleteOutdatedData}
        onCancel={() => { setConfirmDeleteOutdatedData(false); setOutdatedDataPreview(null); }}
      >
        <p className="text-[14px] text-neutral-200">
          {loadingOutdatedDataPreview ? "Loading deletion plan..." : outdatedDataPreview
            ? `Delete ${outdatedDataPreview.packages.length} outdated package records and ${outdatedDataPreview.assessments.length} outdated assessments?`
            : "No outdated data was found."}
        </p>
        <label className="mt-4 flex items-start gap-2.5 rounded-[10px] border border-white/10 bg-white/[0.03] p-3 text-[13px] leading-5 text-neutral-300">
          <input
            className="mt-0.5 h-4 w-4 shrink-0 accent-cyan-600"
            type="checkbox"
            checked={clearVulnerabilityHistory}
            onChange={(event) => setClearVulnerabilityHistory(event.target.checked)}
            disabled={loadingOutdatedDataPreview}
          />
          <span>
            Also clear all vulnerability refresh history ({outdatedDataPreview?.vulnerability_history_count ?? 0} rows).
            This permanently removes previous field values across every project and variant, including current
            vulnerabilities. Current values and refresh timestamps are preserved. New refreshes can record history again.
          </span>
        </label>
      </ConfirmationModal>
    </div>
  );
}

export default Settings;
