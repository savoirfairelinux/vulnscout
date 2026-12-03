# -*- coding: utf-8 -*-
#
# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the bulk context export/import endpoints."""

import os
import json
import pytest

from src.bin.webapp import create_app


def _stride(label):
    """A STRIDE model whose only content is one component named *label* (empty when blank)."""
    return {"components": [{"id": "C1", "name": label}]} if label else {}


def _tm(label):
    """Entry fields whose STRIDE threat model holds only *label*."""
    return {"stride_model": _stride(label)}


def _setup_db(app):
    """Create two projects, each with variants and some context."""
    from src.extensions import db
    from src.models.project import Project
    from src.models.variant import Variant
    from src.models.project_context import ProjectContext
    from src.models.variant_context import VariantContext

    with app.app_context():
        db.drop_all()
        db.create_all()

        project_a = Project.create("ProjectA")
        variant_a1 = Variant.create("VariantA1", project_a.id)
        variant_a2 = Variant.create("VariantA2", project_a.id)

        project_b = Project.create("ProjectB")
        variant_b1 = Variant.create("VariantB1", project_b.id)

        # Project without variants — should not appear in the export.
        Project.create("EmptyProject")

        ProjectContext.upsert(project_a.id, description="ProjectA description")
        ProjectContext.upsert(project_b.id, description="ProjectB description")

        VariantContext.save_editor(variant_a1.id, {
            "variant_description": "A1 variant desc",
            "environment": "prod",
            "other_info": "A1 other",
            "stride": {
                "components": [{"id": "C1", "name": "A1 threat model"}],
                "threats": [{"id": "T1", "category": "tampering", "description": "A1 risks", "target_ids": ["C1"]}],
                "risks": [{"id": "R1", "threat_ids": ["T1"], "likelihood": "low"}],
            },
        })
        VariantContext.save_editor(variant_a2.id, {"stride": _stride("A2 threat model")})
        VariantContext.save_editor(variant_b1.id, {"stride": _stride("B1 threat model")})

        return {
            "project_a_id": str(project_a.id),
            "project_b_id": str(project_b.id),
            "variant_a1_id": str(variant_a1.id),
            "variant_a2_id": str(variant_a2.id),
            "variant_b1_id": str(variant_b1.id),
        }


@pytest.fixture()
def app_with_data():
    os.environ["FLASK_SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    try:
        application = create_app()
        application.config.update({"TESTING": True, "SCAN_FILE": "/dev/null"})
        application._INT_SCAN_FINISHED = True
        data = _setup_db(application)
        yield application, data
    finally:
        os.environ.pop("FLASK_SQLALCHEMY_DATABASE_URI", None)


@pytest.fixture()
def client_and_data(app_with_data):
    application, data = app_with_data
    return application.test_client(), data


def _export_variants(client, url="/api/context/export"):
    """GET the export endpoint and return a flat list of variant records.

    Each record merges the project's ``project_name`` / ``project_description``
    (exposed as ``description``) with the variant fields, so tests can assert
    on a single variant regardless of the nested envelope shape.
    """
    response = client.get(url)
    assert response.status_code == 200
    body = json.loads(response.data)
    assert isinstance(body, dict)
    assert body["version"]
    assert body["exported_at"]
    assert isinstance(body["projects"], list)
    flat = []
    for project in body["projects"]:
        for variant in project["variants"]:
            flat.append({
                "project_name": project["project_name"],
                "description": project["project_description"],
                **variant,
            })
    return flat


def _nest(flat_entries):
    """Group flat ``{project_name, description, variant...}`` dicts into the
    nested ``projects``/``variants`` import payload."""
    by_project: dict = {}
    order: list = []
    for entry in flat_entries:
        pname = entry.get("project_name")
        if pname not in by_project:
            by_project[pname] = {
                "project_name": pname,
                "project_description": entry.get("description"),
                "variants": [],
            }
            order.append(pname)
        variant = {k: v for k, v in entry.items()
                   if k not in ("project_name", "description")}
        by_project[pname]["variants"].append(variant)
    return [by_project[p] for p in order]


# ===========================================================================
# Export
# ===========================================================================

class TestExportContext:

    def test_export_returns_versioned_envelope(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(client.get("/api/context/export").data)
        assert isinstance(body, dict)
        assert body["version"] == "3.1"
        assert isinstance(body["exported_at"], str) and body["exported_at"]
        assert isinstance(body["projects"], list)

    def test_export_groups_variants_under_projects(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(client.get("/api/context/export").data)
        projects = body["projects"]
        # EmptyProject contributes nothing.
        by_name = {p["project_name"]: p for p in projects}
        assert set(by_name) == {"ProjectA", "ProjectB"}
        assert by_name["ProjectA"]["project_description"] == "ProjectA description"
        a_variants = {v["variant_name"] for v in by_name["ProjectA"]["variants"]}
        assert a_variants == {"VariantA1", "VariantA2"}
        # Project fields are not repeated on the variant objects.
        sample = by_name["ProjectA"]["variants"][0]
        assert "project_name" not in sample
        assert "description" not in sample

    def test_export_all_returns_one_entry_per_variant(self, client_and_data):
        client, _ = client_and_data
        entries = _export_variants(client)
        # 3 variants total; EmptyProject contributes nothing.
        assert len(entries) == 3
        keys = {(e["project_name"], e["variant_name"]) for e in entries}
        assert keys == {
            ("ProjectA", "VariantA1"),
            ("ProjectA", "VariantA2"),
            ("ProjectB", "VariantB1"),
        }

    def test_export_entry_shape_and_values(self, client_and_data):
        client, _ = client_and_data
        entries = _export_variants(client)
        entry = next(e for e in entries if e["variant_name"] == "VariantA1")
        assert entry["description"] == "ProjectA description"
        assert entry["variant_description"] == "A1 variant desc"
        assert not {"codebase_source", "codebase_path"} & entry.keys()
        assert entry["environment"] == "prod"
        assert entry["stride_model"]["components"][0]["name"] == "A1 threat model"
        assert entry["stride_model"]["risks"][0]["threat_ids"] == ["T1"]
        assert entry["other_info"] == "A1 other"
        assert not {"editor_mode", "threat_model", "risks"} & set(entry)

    def test_export_single_variant(self, client_and_data):
        client, data = client_and_data
        entries = _export_variants(
            client,
            f"/api/context/export?project_id={data['project_a_id']}"
            f"&variant_id={data['variant_a1_id']}",
        )
        assert len(entries) == 1
        assert entries[0]["variant_name"] == "VariantA1"

    def test_export_single_variant_mismatched_project(self, client_and_data):
        client, data = client_and_data
        response = client.get(
            f"/api/context/export?project_id={data['project_b_id']}"
            f"&variant_id={data['variant_a1_id']}"
        )
        assert response.status_code == 400

    def test_export_single_variant_unknown(self, client_and_data):
        client, data = client_and_data
        response = client.get(
            f"/api/context/export?project_id={data['project_a_id']}"
            "&variant_id=00000000-0000-0000-0000-000000000000"
        )
        assert response.status_code == 404

    def test_export_selected_variant_ids_filters_server_side(self, client_and_data):
        client, data = client_and_data
        entries = _export_variants(
            client,
            f"/api/context/export?variant_ids={data['variant_a1_id']},{data['variant_b1_id']}",
        )
        keys = {(e["project_name"], e["variant_name"]) for e in entries}
        assert keys == {("ProjectA", "VariantA1"), ("ProjectB", "VariantB1")}

    def test_export_selected_single_project_only(self, client_and_data):
        client, data = client_and_data
        body = json.loads(client.get(
            f"/api/context/export?variant_ids={data['variant_a1_id']}"
        ).data)
        # Only ProjectA appears; ProjectB (and EmptyProject) are dropped.
        by_name = {p["project_name"]: p for p in body["projects"]}
        assert set(by_name) == {"ProjectA"}
        assert {v["variant_name"] for v in by_name["ProjectA"]["variants"]} == {"VariantA1"}

    def test_export_selected_unknown_id_yields_empty(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(client.get(
            "/api/context/export?variant_ids=00000000-0000-0000-0000-000000000000"
        ).data)
        assert body["projects"] == []

    def test_export_selected_invalid_id_rejected(self, client_and_data):
        client, _ = client_and_data
        response = client.get("/api/context/export?variant_ids=not-a-uuid")
        assert response.status_code == 400


# ===========================================================================
# Import
# ===========================================================================

class TestImportContext:

    def _post(self, client, payload):
        return client.post(
            "/api/context/import",
            data=json.dumps(payload),
            content_type="application/json",
        )

    def _post_entries(self, client, flat_entries):
        """Nest flat variant dicts into the projects payload before posting."""
        return self._post(client, _nest(flat_entries))

    def test_import_non_array_rejected(self, client_and_data):
        client, _ = client_and_data
        response = self._post(client, {"project_name": "ProjectA"})
        assert response.status_code == 400

    def test_import_envelope_accepted(self, client_and_data):
        client, _ = client_and_data
        payload = {
            "version": "1.0",
            "exported_at": "2026-07-22T00:00:00+00:00",
            "projects": [{
                "project_name": "ProjectA",
                "project_description": "From envelope",
                "variants": [{"variant_name": "VariantA1", **_tm("t")}],
            }],
        }
        response = self._post(client, payload)
        assert response.status_code == 200
        body = json.loads(response.data)
        assert body["imported"] == [
            {"project_name": "ProjectA", "variant_name": "VariantA1"}
        ]
        entries = _export_variants(client)
        entry = next(e for e in entries if e["variant_name"] == "VariantA1")
        assert entry["description"] == "From envelope"

    def test_import_envelope_missing_projects_rejected(self, client_and_data):
        client, _ = client_and_data
        response = self._post(client, {"version": "1.0", "exported_at": "x"})
        assert response.status_code == 400

    def test_import_valid_overwrites(self, client_and_data):
        client, _ = client_and_data
        response = self._post_entries(client, [{
            "project_name": "ProjectA",
            "variant_name": "VariantA1",
            "description": "New ProjectA description",
            "variant_description": "new variant desc",
            "stride_model": _stride("new threat model"),
        }])
        assert response.status_code == 200
        body = json.loads(response.data)
        assert body["imported"] == [
            {"project_name": "ProjectA", "variant_name": "VariantA1"}
        ]
        assert body["ignored"] == []
        assert body["failed"] == []

        # Verify overwrite via export.
        exported = _export_variants(client)
        entry = next(e for e in exported if e["variant_name"] == "VariantA1")
        assert entry["description"] == "New ProjectA description"
        assert entry["variant_description"] == "new variant desc"
        assert entry["stride_model"]["components"] == [
            {"id": "C1", "name": "new threat model", "description": "", "trust_zone": ""}]
        assert entry["stride_model"]["risks"] == []
        # Field omitted from the import is cleared (full overwrite).
        assert entry["environment"] is None

    def test_import_unknown_project_ignored(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [{
            "project_name": "NoSuchProject",
            "variant_name": "VariantA1",
            "description": "d",
            **_tm("t"),
        }]).data)
        assert body["imported"] == []
        assert len(body["ignored"]) == 1
        assert body["ignored"][0]["reason"] == "Project not found"

    def test_import_unknown_variant_ignored(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [{
            "project_name": "ProjectA",
            "variant_name": "NoSuchVariant",
            "description": "d",
            **_tm("t"),
        }]).data)
        assert body["imported"] == []
        assert body["ignored"][0]["reason"] == "Variant not found"

    def test_import_missing_mandatory_fails(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [{
            "project_name": "ProjectA",
            "variant_name": "VariantA1",
            "description": "  ",  # blank
            **_tm("t"),
        }]).data)
        assert body["imported"] == []
        assert body["failed"][0]["reason"] == "Missing mandatory field(s): description"

    def test_import_missing_identity_ignored(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [
            {"description": "d", **_tm("t")}
        ]).data)
        assert body["ignored"][0]["reason"] == "Missing project_name or variant_name"

    def test_import_ignores_unknown_fields(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [{
            "project_name": "ProjectB",
            "variant_name": "VariantB1",
            "description": "d",
            **_tm("t"),
            "bogus_field": "hello",
        }]).data)
        assert body["imported"] == [
            {"project_name": "ProjectB", "variant_name": "VariantB1"}
        ]
        exported = _export_variants(client)
        entry = next(e for e in exported if e["variant_name"] == "VariantB1")
        assert "bogus_field" not in entry

    def test_import_mixed_batch(self, client_and_data):
        client, _ = client_and_data
        body = json.loads(self._post_entries(client, [
            {"project_name": "ProjectA", "variant_name": "VariantA1",
             "description": "d", **_tm("t")},
            {"project_name": "ProjectA", "variant_name": "NoSuchVariant",
             "description": "d", **_tm("t")},
            {"project_name": "ProjectB", "variant_name": "VariantB1",
             "description": "d", "stride_model": {"risks": [{"id": "R1", "threat_ids": []}]}},
        ]).data)
        assert len(body["imported"]) == 1
        assert len(body["ignored"]) == 1
        assert len(body["failed"]) == 1


# ===========================================================================
# Format 2.0 (editor data)
# ===========================================================================

_STRIDE_MODEL = {
    "components": [
        {"id": "C1", "name": "Updater", "description": "", "trust_zone": "device"},
        {"id": "C2", "name": "Server", "description": "", "trust_zone": "internet"},
    ],
    "interactions": [
        {"id": "I1", "name": "Download", "source_id": "C1", "destination_id": "C2",
         "interface": "HTTPS", "data": "fw", "trust_boundary": "device/internet"},
    ],
    "threats": [
        {"id": "T1", "category": "tampering", "description": "Swapped", "target_ids": ["C1", "I1"]},
    ],
    "risks": [
        {"id": "R1", "description": "", "threat_ids": ["T1"], "likelihood": "high", "impact": "medium", "mitigation": "", "residual": ""},
    ],
}


def _make_stride(app, variant_id, **overrides):
    import uuid
    from src.models.variant_context import VariantContext
    payload = {
        "variant_description": "stride desc",
        "system": {"scope": "Firmware", "actors": None, "entry_points": None, "trust_boundaries": None},
        "stride": _STRIDE_MODEL,
    }
    payload.update(overrides)
    with app.app_context():
        VariantContext.save_editor(uuid.UUID(variant_id), payload)


def _post_json(client, payload):
    return client.post("/api/context/import", data=json.dumps(payload), content_type="application/json")


class TestExportImportStructuredContext:

    def test_unknown_system_key_cannot_clear_model(self, app_with_data):
        app, data = app_with_data
        _make_stride(app, data["variant_a1_id"])
        client = app.test_client()
        before = _export_variants(client)
        result = _post_json(client, [{"project_name": "ProjectA", "project_description": "Do not overwrite",
                                     "variants": [{"variant_name": "VariantA1", "context_configured": True,
                                                   "system": {"trust_boundary": "Between services"},
                                                   "stride_model": {}}]}]).get_json()
        assert result["failed"][0]["reason"] == "system.trust_boundary: unknown field in empty replacement"
        assert _export_variants(client) == before

    @pytest.mark.parametrize("marker,reason", [
        ({}, "context: blank imports require context_configured: true"),
        *[({"context_configured": value}, "context_configured must be a boolean")
          for value in ("false", 0, None)],
    ])
    def test_ambiguous_blank_import_preserves_destination(self, app_with_data, marker, reason):
        app, data = app_with_data
        _make_stride(app, data["variant_a1_id"])
        client = app.test_client()
        before = _export_variants(client)
        # Shape written by the previous 3.0 exporter for an untouched variant.
        variant = {"variant_name": "VariantA1", "variant_description": None, "environment": None,
                   "other_info": None, "system": dict.fromkeys(("scope", "actors", "entry_points", "trust_boundaries")),
                   "stride_model": {"components": [], "interactions": [], "threats": [], "risks": []},
                   "files": [], **marker}
        result = _post_json(client, {"version": "3.0", "projects": [{
            "project_name": "ProjectA", "project_description": "Do not overwrite", "variants": [variant],
        }]}).get_json()
        assert result["imported"] == result["ignored"] == []
        assert result["failed"] == [
            {"project_name": "ProjectA", "variant_name": "VariantA1", "reason": reason},
        ]
        assert _export_variants(client) == before

    @pytest.mark.parametrize("source", ["untouched", "metadata_only", "text_only", "editor_text", "explicit_clear"])
    def test_bulk_round_trip_distinguishes_unsaved_and_cleared_context(self, app_with_data, source):
        import uuid
        from src.helpers.stride_model import empty_stride_model
        from src.models.variant import Variant
        from src.models.variant_context import VariantContext

        app, data = app_with_data
        with app.app_context():
            variant_id = Variant.create("Gateway", uuid.UUID(data["project_a_id"])).id
            if source != "untouched":
                VariantContext.get_or_create(variant_id)
        client = app.test_client()
        url = f"/api/variants/{variant_id}/context"
        if source in ("text_only", "editor_text", "explicit_clear"):
            payload = {} if source == "text_only" else {"stride": {}}
            if source != "explicit_clear":
                payload["environment"] = "Lab"
            assert client.put(url, json=payload).status_code == 200
        exported = client.get("/api/context/export").get_json()
        saved = client.put(url, json={
            "variant_description": "Destination", "system": {"scope": "Firmware"}, "stride": _STRIDE_MODEL,
        })
        assert saved.status_code == 200
        load_url = f"/api/context?project_id={data['project_a_id']}&variant_id={variant_id}"
        before = client.get(load_url).get_json()
        result = _post_json(client, exported).get_json()
        assert result["failed"] == []
        after = client.get(load_url).get_json()
        if source in ("explicit_clear", "editor_text", "text_only"):
            assert {"project_name": "ProjectA", "variant_name": "Gateway"} in result["imported"]
            assert after["variant_description"] is None
            assert after["environment"] == (None if source == "explicit_clear" else "Lab")
            if source == "text_only":
                assert after["editor"]["system"] == before["editor"]["system"]
                assert after["editor"]["stride"] == before["editor"]["stride"]
            else:
                assert not any(after["editor"]["system"].values())
                assert after["editor"]["stride"] == empty_stride_model()
        else:
            assert result["ignored"] == [{"project_name": "ProjectA", "variant_name": "Gateway",
                                          "reason": "Source variant has no saved context"}]
            assert after == before

    def test_export_v3_contains_editor_fields_without_legacy_codebase_settings(self, app_with_data):
        app, data = app_with_data
        _make_stride(app, data["variant_a2_id"])
        client = app.test_client()
        body = json.loads(client.get("/api/context/export").data)
        assert body["version"] == "3.1"
        entries = _export_variants(client)
        stride = next(e for e in entries if e["variant_name"] == "VariantA2")
        assert not {"codebase_source", "codebase_path"} & stride.keys()
        assert stride["system"]["scope"] == "Firmware"
        assert stride["stride_model"] == _STRIDE_MODEL
        # Stored data only, not the agent rendering.
        assert not {"editor_mode", "threat_model", "risks"} & set(stride)
        other = next(e for e in entries if e["variant_name"] == "VariantA1")
        assert set(other["system"]) == {"scope", "actors", "entry_points", "trust_boundaries"}
        assert other["stride_model"]["interactions"] == []

    def test_export_lists_files_and_import_ignores_them(self, app_with_data):
        import uuid
        from src.extensions import db
        from src.models.variant_context import ContextFile, VariantContext
        app, data = app_with_data
        _make_stride(app, data["variant_a2_id"])
        with app.app_context():
            vc = VariantContext.get_by_variant(uuid.UUID(data["variant_a2_id"]))
            for name, description in (("src.zip", "Firmware sources"), ("app.c", None)):
                db.session.add(ContextFile(variant_context_id=vc.id, original_name=name,
                                           file_path=f"/nonexistent/{name}", description=description))
            db.session.commit()
        client = app.test_client()
        entries = _export_variants(client)
        exported = next(e for e in entries if e["variant_name"] == "VariantA2")
        assert exported["files"] == [
            {"original_name": "app.c", "description": None},
            {"original_name": "src.zip", "description": "Firmware sources"},
        ]
        assert next(e for e in entries if e["variant_name"] == "VariantA1")["files"] == []

        exported["files"] = [{"original_name": "other.c", "description": "not uploaded"}]
        result = json.loads(_post_json(client, _nest([exported])).data)
        assert result["failed"] == [] and len(result["imported"]) == 1
        with app.app_context():
            vc = VariantContext.get_by_variant(uuid.UUID(data["variant_a2_id"]))
            assert sorted(f.original_name for f in vc.files) == ["app.c", "src.zip"]

    def test_export_import_round_trip_stride(self, app_with_data):
        from src.extensions import db
        from src.models.variant_context import VariantContext
        app, data = app_with_data
        _make_stride(app, data["variant_a2_id"])
        client = app.test_client()
        before = json.loads(client.get(
            f"/api/context?project_id={data['project_a_id']}&variant_id={data['variant_a2_id']}").data)["editor"]
        exported = json.loads(client.get("/api/context/export").data)
        with app.app_context():
            for vc in db.session.execute(db.select(VariantContext)).scalars().all():
                db.session.delete(vc)
            db.session.commit()
        result = json.loads(_post_json(client, exported["projects"]).data)
        assert result["failed"] == []
        after = json.loads(client.get(
            f"/api/context?project_id={data['project_a_id']}&variant_id={data['variant_a2_id']}").data)["editor"]
        before.pop("updated_at"), after.pop("updated_at")
        assert after == before

    def test_import_v1_text_entry_fails(self, client_and_data):
        client, _ = client_and_data
        result = json.loads(_post_json(client, {"version": "1.0", "projects": [{
            "project_name": "ProjectA", "project_description": "should not apply",
            "variants": [{"variant_name": "VariantA1",
                          "threat_model": "legacy tm", "risks": "r"}],
        }]}).data)
        assert result["imported"] == []
        assert result["failed"][0]["reason"] == "model: must be an object"
        entry = next(e for e in _export_variants(client) if e["variant_name"] == "VariantA1")
        assert entry["stride_model"]["components"][0]["name"] == "A1 threat model"
        assert entry["description"] == "ProjectA description"

    @pytest.mark.parametrize("stride,reason", [
        (None, "model: must be an object"),
        ({"components": "nope"}, "components: must be a list"),
        ({"threats": None}, "threats: must be a list"),
        ({"threat": [{"id": "T1"}]}, "model: expected at least one of: components, interactions, threats, risks"),
        ({"components": [], "threat": [{"id": "T1"}]}, "model: cannot clear tables with unknown table names"),
    ])
    def test_import_v2_invalid_model_fails_entry(self, client_and_data, stride, reason):
        client, _ = client_and_data
        before = next(e for e in _export_variants(client) if e["variant_name"] == "VariantA1")
        result = json.loads(_post_json(client, [{
            "project_name": "ProjectA", "project_description": "d",
            "variants": [
                {"variant_name": "VariantA1",
                 "stride_model": stride},
                {"variant_name": "VariantA2", **_tm("ok")},
            ],
        }]).data)
        failed = {f["variant_name"]: f["reason"] for f in result["failed"]}
        assert failed["VariantA1"] == reason
        assert "VariantA2" not in failed
        assert result["imported"] == [{"project_name": "ProjectA", "variant_name": "VariantA2"}]
        after = next(e for e in _export_variants(client) if e["variant_name"] == "VariantA1")
        # A sibling entry updates the shared project description, not this variant.
        assert {**after, "description": before["description"]} == before

    def test_unmarked_v3_text_only_import_preserves_system_and_stride(self, app_with_data):
        app, data = app_with_data
        _make_stride(app, data["variant_a1_id"])
        client = app.test_client()
        result = _post_json(client, {"version": "3.0", "projects": [{
            "project_name": "ProjectA", "project_description": "d",
            "variants": [{"variant_name": "VariantA1", "environment": "Lab", "variant_description": None,
                          "other_info": None, "files": [],
                          "system": dict.fromkeys(("scope", "actors", "entry_points", "trust_boundaries")),
                          "stride_model": {"components": [], "interactions": [], "threats": [], "risks": []}}],
        }]}).get_json()
        assert result["failed"] == []
        entry = next(e for e in _export_variants(client) if e["variant_name"] == "VariantA1")
        assert entry["environment"] == "Lab"
        assert entry["variant_description"] is None
        assert entry["system"]["scope"] == "Firmware"
        assert entry["stride_model"] == _STRIDE_MODEL

    def test_import_v2_0_legacy_risks_are_upgraded(self, client_and_data):
        client, _ = client_and_data
        legacy = {**_STRIDE_MODEL, "risks": [
            {"threat_id": "T1", "likelihood": "high", "impact": "medium", "mitigation": "", "residual": ""},
            {"threat_id": "T1", "likelihood": "low", "impact": None, "mitigation": "Sign", "residual": ""},
        ]}
        result = json.loads(_post_json(client, {"version": "2.0", "projects": [{
            "project_name": "ProjectA", "project_description": "d",
            "variants": [{"variant_name": "VariantA1", "codebase_source": "paths",
                          "codebase_path": "/obsolete",
                          "system": {"scope": "Firmware"}, "stride_model": legacy}],
        }]}).data)
        assert result["failed"] == []
        entry = next(e for e in _export_variants(client) if e["variant_name"] == "VariantA1")
        assert not {"codebase_source", "codebase_path"} & entry.keys()
        assert entry["stride_model"]["risks"] == [
            {"id": "R1", "description": "", "threat_ids": ["T1"], "likelihood": "high", "impact": "medium",
             "mitigation": "", "residual": ""},
            {"id": "R2", "description": "", "threat_ids": ["T1"], "likelihood": "low", "impact": None,
             "mitigation": "Sign", "residual": ""},
        ]


# ===========================================================================
# End-to-end STRIDE flow
# ===========================================================================

def _stride_editor_payload():
    return {
        "variant_description": "Flow gateway",
        "environment": "Linux",
        "other_info": None,
        "system": {"scope": "Firmware", "actors": None, "entry_points": None, "trust_boundaries": None},
        "stride": _STRIDE_MODEL,
    }


_FORMAT = {
    "sections": [{"id": "confidence", "enabled": True, "label": "Confidence"},
                 {"id": "verdict", "enabled": True}],
    "layout": "lines",
    "style_notes": "Plain words.",
}


class TestAssessmentFormatTransfer:

    def _post(self, client, payload):
        return client.post("/api/context/import", data=json.dumps(payload), content_type="application/json")

    def _project(self, client, name):
        body = json.loads(client.get("/api/context/export").data)
        return next(p for p in body["projects"] if p["project_name"] == name)

    def _set_format(self, client, project_id, value):
        response = client.put(f"/api/projects/{project_id}/context", json={"assessment_format": value})
        assert response.status_code == 200

    def test_export_includes_the_project_format(self, client_and_data):
        client, data = client_and_data
        assert self._project(client, "ProjectA")["assessment_format"] is None
        self._set_format(client, data["project_a_id"], _FORMAT)
        assert self._project(client, "ProjectA")["assessment_format"] == _FORMAT
        single = json.loads(client.get(
            f"/api/context/export?project_id={data['project_a_id']}&variant_id={data['variant_a1_id']}").data)
        assert single["projects"][0]["assessment_format"] == _FORMAT

    def test_import_sets_and_resets_the_format(self, client_and_data):
        client, _ = client_and_data
        project = {"project_name": "ProjectA", "project_description": "desc",
                   "variants": [{"variant_name": "VariantA1", **_tm("t")}]}
        body = json.loads(self._post(client, [{**project, "assessment_format": _FORMAT}]).data)
        assert body["failed"] == [] and len(body["imported"]) == 1
        assert self._project(client, "ProjectA")["assessment_format"] == _FORMAT

        self._post(client, [{**project, "assessment_format": None}])
        assert self._project(client, "ProjectA")["assessment_format"] is None

    @pytest.mark.parametrize("nested", [{}, {"assessment_format": None, "description": "Wrong scope"}])
    def test_import_without_the_key_keeps_the_destination_format(self, client_and_data, nested):
        client, data = client_and_data
        self._set_format(client, data["project_a_id"], _FORMAT)
        body = json.loads(self._post(client, [{
            "project_name": "ProjectA", "project_description": "From 3.0",
            "variants": [{"variant_name": "VariantA1", **_tm("t"), **nested}],
        }]).data)
        assert body["failed"] == []
        exported = self._project(client, "ProjectA")
        assert exported["project_description"] == "From 3.0"
        assert exported["assessment_format"] == _FORMAT

    @pytest.mark.parametrize(("description", "format_value", "field"), [
        ("Changed", {"sections": [{"id": "severity"}]}, "assessment_format.sections[0].id"),
        (" ", None, "project_description"),
    ])
    def test_invalid_settings_fail_the_project_without_writing(self, client_and_data, description, format_value, field):
        client, data = client_and_data
        self._set_format(client, data["project_a_id"], _FORMAT)
        body = json.loads(self._post(client, [{
            "project_name": "ProjectA", "project_description": description,
            "assessment_format": format_value,
            "variants": [{"variant_name": "VariantA1", "variant_description": "changed", **_tm("t")}],
        }]).data)
        assert body["imported"] == []
        assert body["failed"] == []
        assert body["projects"]["failed"][0]["project_name"] == "ProjectA"
        assert field in body["projects"]["failed"][0]["reason"]
        exported = self._project(client, "ProjectA")
        assert exported["project_description"] == "ProjectA description"
        assert exported["assessment_format"] == _FORMAT
        a1 = next(v for v in exported["variants"] if v["variant_name"] == "VariantA1")
        assert a1["variant_description"] == "A1 variant desc"

    @pytest.mark.parametrize("variant_state", ["untouched", "invalid", "empty", "configured"])
    def test_round_trip_format_without_description(self, app_with_data, variant_state):
        from src.models.project import Project
        from src.models.variant import Variant

        app, _ = app_with_data
        with app.app_context():
            project = Project.create("FormatOnly")
            source_id = project.id
            Variant.create("VariantB1", source_id)

        client = app.test_client()
        self._set_format(client, source_id, _FORMAT)
        exported = self._project(client, "FormatOnly")
        assert exported["project_description"] is None
        assert exported["variants"][0]["context_configured"] is False
        exported["project_name"] = "ProjectB"
        if variant_state == "invalid":
            exported["variants"] = [{"variant_name": "VariantB1", "stride_model": None}]
        elif variant_state == "empty":
            exported["variants"] = []
        elif variant_state == "configured":
            exported["variants"] = [{"variant_name": "VariantB1", **_tm("Restored")}]
        before = self._project(client, "ProjectB")

        result = self._post(client, {"version": "3.1", "projects": [exported]}).get_json()

        assert result["projects"] == {"imported": [{"project_name": "ProjectB"}], "ignored": [], "failed": []}
        assert len(result["ignored"]) == (variant_state == "untouched")
        assert len(result["failed"]) == (variant_state == "invalid")
        assert len(result["imported"]) == (variant_state == "configured")
        after = self._project(client, "ProjectB")
        assert after["assessment_format"] == _FORMAT
        assert after["project_description"] == before["project_description"]
        if variant_state != "configured":
            assert after["variants"] == before["variants"]
        else:
            assert after["variants"][0]["stride_model"]["components"][0]["name"] == "Restored"

    def test_round_trip_to_another_project(self, client_and_data):
        client, data = client_and_data
        self._set_format(client, data["project_a_id"], _FORMAT)
        exported = self._project(client, "ProjectA")
        exported["project_name"] = "ProjectB"
        exported["variants"] = [{**exported["variants"][0], "variant_name": "VariantB1"}]
        body = json.loads(self._post(client, {"version": "3.1", "projects": [exported]}).data)
        assert body["failed"] == []
        assert self._project(client, "ProjectB")["assessment_format"] == _FORMAT


def _flow_editor(client, project_id, variant_id):
    response = client.get(f"/api/context?project_id={project_id}&variant_id={variant_id}")
    assert response.status_code == 200
    return json.loads(response.data)


def test_stride_flow_end_to_end(app_with_data, tmp_path, monkeypatch):
    from io import BytesIO
    from src.extensions import db
    from src.models.project import Project
    from src.models.variant import Variant
    from src.models.variant_context import VariantContext

    monkeypatch.setenv("VULNSCOUT_CACHE_DIR", str(tmp_path))
    app, _ = app_with_data
    client = app.test_client()
    with app.app_context():
        project = Project.create("FlowProject")
        variant = Variant.create("FlowVariant", project.id)
        project_id, variant_id = str(project.id), str(variant.id)

    assert client.put(f"/api/projects/{project_id}/context",
                      json={"description": "Flow project"}).status_code == 200
    assert client.put(f"/api/variants/{variant_id}/context", json=_stride_editor_payload()).status_code == 200
    upload = client.post(f"/api/variants/{variant_id}/context/files",
                         data={"file": (BytesIO(b"int main(void) { return 0; }"), "main.c")})
    assert upload.status_code == 201

    merged = _flow_editor(client, project_id, variant_id)
    assert "Threats:\nTampering\n- T1" in merged["threat_model"]
    assert "Likelihood: High" in merged["risks"]
    assert "codebase_path" not in merged
    assert [f["id"] for f in merged["files"]] == [json.loads(upload.data)["id"]]

    legacy = client.put(f"/api/variants/{variant_id}/context", json={"threat_model": "legacy"})
    assert legacy.status_code == 400
    assert set(json.loads(legacy.data)["fields"]) == {"threat_model"}

    exported = json.loads(client.get("/api/context/export").data)
    with app.app_context():
        for vc in db.session.execute(db.select(VariantContext)).scalars().all():
            db.session.delete(vc)
        db.session.commit()
    result = json.loads(_post_json(client, exported).data)
    assert result["failed"] == []
    assert {"project_name": "FlowProject", "variant_name": "FlowVariant"} in result["imported"]

    def without_files(editor):
        return {k: v for k, v in editor.items() if k not in ("files", "updated_at")}

    after = _flow_editor(client, project_id, variant_id)
    assert after["files"] == []
    assert without_files(after["editor"]) == without_files(merged["editor"])
    assert after["editor"]["stride"] == _STRIDE_MODEL
