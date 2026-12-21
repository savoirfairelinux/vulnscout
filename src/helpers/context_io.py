# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only
"""Shared import/export logic for AI assessment context.

Both the HTTP routes (``src/routes/context.py``) and the CLI commands
(``src/bin/cmd_context.py``) build on these helpers so the export file format
and import semantics stay in one place.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import NotRequired, Optional, TypedDict

from ..controllers.context import ProjectContextController, VariantContextController
from ..models.project import Project
from ..models.project_context import KEEP, ProjectContext
from ..models.variant import Variant
from ..models.variant_context import VariantContext, default_editor_block
from ..helpers.stride_model import SYSTEM_KEYS, StrideValidationError, empty_stride_model, upgrade_legacy_risks

# Version of the export file format. Bump the major component only on a
# breaking change to the entry shape.
EXPORT_VERSION = "3.1"


class ExportedFile(TypedDict):
    """Uploaded codebase reference listed by name; the content is not exported."""
    original_name: str
    description: Optional[str]


class VariantEntry(TypedDict):
    """One exported variant's context (nested under its project)."""
    variant_name: str
    context_configured: NotRequired[bool]
    variant_description: Optional[str]
    environment: Optional[str]
    other_info: Optional[str]
    system: dict
    stride_model: dict
    files: list[ExportedFile]


class ProjectEntry(TypedDict):
    """One exported project with its variants nested underneath."""
    project_name: str
    project_description: Optional[str]
    assessment_format: Optional[dict]
    variants: list[VariantEntry]


class ExportDocument(TypedDict):
    """Versioned export envelope grouping variants under their project."""
    version: str
    exported_at: str
    projects: list[ProjectEntry]


def variant_entry(variant: Variant, vc: Optional[VariantContext]) -> VariantEntry:
    """Export structured context, not server paths or rendered threat-model text."""
    if vc is None:
        block = default_editor_block()
        editor: dict = {
            "system": block["system"],
            "stride_model": block["stride"],
        }
    else:
        editor = {
            "system": {key: getattr(vc, f"system_{key}") for key in SYSTEM_KEYS},
            "stride_model": vc.stride_model if vc.stride_model is not None else empty_stride_model(),
        }
    entry: VariantEntry = {
        "variant_name": variant.name,
        "variant_description": vc.variant_description if vc else None,
        "environment": vc.environment if vc else None,
        "other_info": vc.other_info if vc else None,
        **editor,  # type: ignore[typeddict-item]
        "files": [
            {"original_name": f.original_name, "description": f.description}
            for f in sorted(vc.files, key=lambda f: f.original_name)
        ] if vc else [],
    }
    if vc and (vc.stride_model is not None or any(v and v.strip() for v in editor["system"].values())):
        entry["context_configured"] = True
    elif not vc or not any(v and v.strip() for v in (vc.variant_description, vc.environment, vc.other_info)):
        entry["context_configured"] = False
    # Text-only saves carry no authority to clear the destination's System or STRIDE.
    return entry


def project_entry(project: Project, pc: Optional[ProjectContext],
                  variants: list[VariantEntry]) -> ProjectEntry:
    """Build one export entry for a project with its variants nested."""
    return {
        "project_name": project.name,
        "project_description": pc.description if pc else None,
        "assessment_format": pc.assessment_format if pc else None,
        "variants": variants,
    }


def collect_entries(project_id: Optional[uuid.UUID] = None,
                    variant_id: Optional[uuid.UUID] = None,
                    variant_ids: Optional[set[uuid.UUID]] = None) -> list[ProjectEntry]:
    """Collect export entries grouped by project.

    With no arguments, returns one project entry per project (each with its
    variants nested). With both *project_id* and *variant_id*, returns a
    single-project list containing only that variant. With *variant_ids*, only
    variants whose id is in the set are included (projects with no matching
    variant are dropped); *variant_ids* cannot be combined with the
    single-variant arguments.

    Raises
    ------
    ValueError
        If exactly one of *project_id* / *variant_id* is given, the variant
        does not belong to the project, or *variant_ids* is combined with the
        single-variant arguments.
    LookupError
        If the requested project or variant does not exist.
    """
    if (project_id is None) != (variant_id is None):
        raise ValueError("Both project_id and variant_id are required for a single-variant export")

    if variant_ids is not None and (project_id is not None or variant_id is not None):
        raise ValueError("variant_ids cannot be combined with a single-variant export")

    if project_id is not None and variant_id is not None:
        project = Project.get_by_id(project_id)
        if project is None:
            raise LookupError("Project not found")
        variant = Variant.get_by_id(variant_id)
        if variant is None:
            raise LookupError("Variant not found")
        if variant.project_id != project_id:
            raise ValueError("Variant does not belong to the specified project")
        pc = ProjectContext.get_by_project(project_id)
        vc = VariantContext.get_by_variant(variant_id)
        return [project_entry(project, pc, [variant_entry(variant, vc)])]

    projects: list[ProjectEntry] = []
    for project in Project.get_all():
        pc = ProjectContext.get_by_project(project.id)
        variants: list[VariantEntry] = []
        for variant in Variant.get_by_project(project.id):
            if variant_ids is not None and variant.id not in variant_ids:
                continue
            vc = VariantContext.get_by_variant(variant.id)
            variants.append(variant_entry(variant, vc))
        if not variants:
            continue
        projects.append(project_entry(project, pc, variants))
    return projects


def build_export_document(projects: list[ProjectEntry]) -> ExportDocument:
    """Wrap *projects* in the versioned export envelope."""
    return {
        "version": EXPORT_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "projects": projects,
    }


def extract_entries(body) -> list:
    """Extract project groups, retaining settings-only groups.

    Accepts either the versioned envelope (a dict with a ``projects`` list) or
    a bare list of project objects. The envelope metadata is ignored.

    Raises
    ------
    ValueError
        If *body* is neither a list of projects nor a dict containing a
        ``projects`` list, or if a project's ``variants`` is not a list.
    """
    if isinstance(body, list):
        projects: list = body
    elif isinstance(body, dict):
        raw_projects = body.get("projects")
        if not isinstance(raw_projects, list):
            raise ValueError("Object body must contain a 'projects' array")
        projects = raw_projects
    else:
        raise ValueError("Body must be a JSON array of projects or an object with a 'projects' array")

    for project in projects:
        if isinstance(project, dict) and not isinstance(project.get("variants"), list):
            raise ValueError("Each project must contain a 'variants' array")
    return [project for project in projects
            if not isinstance(project, dict) or project["variants"] or "assessment_format" in project]


def retarget_entries(entries: list, project_name: str, variant_name: str | None = None) -> list:
    """Point import groups at *project_name* (and optionally one variant).

    Without *variant_name*, every record keeps its variant name and the file
    must name at most one project. With *variant_name*, the file must hold
    exactly one record.

    Raises
    ------
    ValueError
        If the file does not fit the requested target.
    """
    if variant_name is not None:
        count = sum(len(entry["variants"]) if isinstance(entry, dict) else 1 for entry in entries)
        if count != 1:
            raise ValueError(f"--variant needs a file with exactly one entry; found {count}")
        if len(entries) != 1:
            raise ValueError("--variant needs a file that names only one project")
    else:
        names = sorted({
            entry["project_name"] for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("project_name"), str)
        })
        if len(names) > 1:
            raise ValueError(
                "--project needs a file that names one project; "
                f"it names more than one project ({', '.join(names)})"
            )
    retargeted: list = []
    for entry in entries:
        if not isinstance(entry, dict):
            retargeted.append(entry)
            continue
        updated = {**entry, "project_name": project_name}
        if variant_name is not None and isinstance(entry["variants"][0], dict):
            updated["variants"] = [{**entry["variants"][0], "variant_name": variant_name}]
        retargeted.append(updated)
    return retargeted


def import_entries(entries: list) -> dict:
    """Apply import groups and classify project settings and variants separately.

    Upserts run with ``commit=False``; the caller is responsible for committing
    (or rolling back) the surrounding transaction so the whole batch is atomic.

    Files without ``assessment_format`` keep the legacy behavior: the
    description is imported only alongside a valid variant.
    """
    variants: dict[str, list[dict]] = {"imported": [], "ignored": [], "failed": []}
    projects: dict[str, list[dict]] = {"imported": [], "ignored": [], "failed": []}

    for group in entries:
        if not isinstance(group, dict):
            variants["failed"].append({
                "project_name": None,
                "variant_name": None,
                "reason": "Entry is not a JSON object",
            })
            continue

        project_name = _txt(group.get("project_name"))
        project = Project.get_by_name(project_name) if project_name else None
        description = group.get("project_description")
        import_settings = "assessment_format" in group
        if import_settings:
            ident = {"project_name": project_name}
            if project is None:
                reason = "Project not found" if project_name else "Missing project_name"
                projects["ignored"].append({**ident, "reason": reason})
            else:
                try:
                    if description is not None and (not isinstance(description, str) or not description.strip()):
                        raise StrideValidationError({"project_description": "must be a nonblank string or null"})
                    ProjectContextController.upsert(
                        project.id, description=KEEP if description is None else description,
                        assessment_format=group["assessment_format"], commit=False,
                    )
                except StrideValidationError as exc:
                    projects["failed"].append({**ident, "reason": str(exc)})
                    continue
                projects["imported"].append(ident)

        for entry in group["variants"]:
            status, item = _import_variant(project_name, project, entry, description, import_settings)
            variants[status].append(item)

    return {**variants, "projects": projects}


def _txt(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _import_variant(project_name: str | None, project: Project | None, entry: object,
                    description: object, import_settings: bool) -> tuple[str, dict]:
    if not isinstance(entry, dict):
        return "failed", {"project_name": None, "variant_name": None, "reason": "Entry is not a JSON object"}

    variant_name = _txt(entry.get("variant_name"))
    ident = {"project_name": project_name, "variant_name": variant_name}
    if not project_name or not variant_name:
        return "ignored", {**ident, "reason": "Missing project_name or variant_name"}
    if project is None:
        return "ignored", {**ident, "reason": "Project not found"}
    variant = Variant.get_by_name_and_project(variant_name, project.id)
    if variant is None:
        return "ignored", {**ident, "reason": "Variant not found"}
    configured = entry.get("context_configured")
    if "context_configured" in entry and not isinstance(configured, bool):
        return "failed", {**ident, "reason": "context_configured must be a boolean"}
    if configured is False:
        return "ignored", {**ident, "reason": "Source variant has no saved context"}
    legacy_description = None if import_settings else _txt(description)
    if not import_settings and not (legacy_description and legacy_description.strip()):
        return "failed", {**ident, "reason": "Missing mandatory field(s): description"}
    try:
        VariantContextController.save_editor(variant.id, _editor_payload(entry), commit=False,
                                             replace_empty_model=configured is True)
    except StrideValidationError as exc:
        return "failed", {**ident, "reason": str(exc)}
    if legacy_description is not None:
        ProjectContextController.upsert(project.id, description=legacy_description, commit=False)
    return "imported", ident


def _editor_payload(entry: dict) -> dict:
    """Map an export entry onto the ``save_editor`` payload.
    2.0 risks (single ``threat_id``) are upgraded to the 2.1 shape.

    ``files`` only lists upload names, so it is not imported.
    """
    return {
        "variant_description": entry.get('variant_description'),
        "environment": entry.get('environment'),
        "other_info": entry.get('other_info'),
        "system": entry.get('system'),
        "stride": upgrade_legacy_risks(entry.get('stride_model')),
    }
