from typing import Optional
from urllib.parse import quote

import httpx

from vulnscout_mcp.source_timeout import timeout_recovery


class VulnScoutError(Exception):
    """Raised when VulnScout API returns an error or is unreachable."""
    pass


class VulnScoutConflict(VulnScoutError):
    """Raised on HTTP 409: the resource changed since it was read."""


class VulnScoutClient:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.import_revisions: dict[str, str] = {}

    def write_assessment(self, vuln_id: str, payload: dict) -> dict:
        """POST /api/vulnerabilities/<vuln_id>/assessments.

        Returns the parsed JSON response on success.
        Raises VulnScoutError on non-2xx response or connection failure.
        """
        url = f"{self.base_url}/api/vulnerabilities/{vuln_id}/assessments"
        try:
            with httpx.Client() as http:
                response = http.post(url, json=payload)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_assessment(self, assessment_id: str) -> dict:
        """GET /api/assessments/<assessment_id>."""
        url = f"{self.base_url}/api/assessments/{assessment_id}"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_projects(self) -> list:
        """GET /api/projects. Returns a list of {id, name} dicts."""
        url = f"{self.base_url}/api/projects"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_variants_by_project(self, project_id: str) -> list:
        """GET /api/projects/<project_id>/variants. Returns a list of {id, name, project_id} dicts."""
        url = f"{self.base_url}/api/projects/{project_id}/variants"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_variants(self) -> list:
        """GET /api/variants. Returns a list of {id, name, project_id} dicts across all projects."""
        url = f"{self.base_url}/api/variants"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_dependency_graph(self, variant_id: str) -> dict:
        """Read the same active-SBOM graph used by the SBOM dependency view."""
        if not variant_id:
            raise VulnScoutError("A variant scope is required.")
        try:
            with httpx.Client(timeout=30) as http:
                response = http.get(f"{self.base_url}/api/package-dependencies",
                                    params={"variant_id": variant_id})
        except httpx.RequestError as exc:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}") from exc
        if not response.is_success:
            try:
                message = response.json().get("error", response.text)
            except (ValueError, AttributeError):
                message = response.text
            raise VulnScoutError(message)
        try:
            graph = response.json()
            documents = graph["documents"]
            if not isinstance(documents, list) or any(doc["variant_id"] != variant_id for doc in documents):
                raise ValueError
            for doc in documents:
                if (not all(isinstance(doc[key], str) for key in ("id", "source_name", "variant_name"))
                        or not isinstance(doc["dependencies_recorded"], bool)
                        or not isinstance(doc["packages"], list) or not isinstance(doc["edges"], list)):
                    raise ValueError
                if any(not isinstance(package["id"], str) for package in doc["packages"]):
                    raise ValueError
                if any(not all(isinstance(edge[key], str) for key in ("package_id", "dependency_id"))
                       for edge in doc["edges"]):
                    raise ValueError
                targets = doc.get("build_targets", [])
                if not isinstance(targets, list):
                    raise ValueError
                for target in targets:
                    if (not all(isinstance(target[key], str) for key in ("id", "name"))
                            or not isinstance(target["package_ids"], list)
                            or not all(isinstance(value, str) for value in target["package_ids"])
                            or not isinstance(target["languages"], list)):
                        raise ValueError
                    for language in target["languages"]:
                        if (not isinstance(language["language"], str)
                                or any(not isinstance(language[key], list)
                                       or not all(isinstance(value, str) for value in language[key])
                                       for key in ("flags", "defines"))):
                            raise ValueError
                for edge in doc["edges"]:
                    declarations = edge.get("declarations", [])
                    if not isinstance(declarations, list) or any(
                        not all(isinstance(declaration[key], str) for key in (
                            "relationship_type", "lifecycle_scope", "source_document_id", "source_name",
                        )) for declaration in declarations
                    ):
                        raise ValueError
        except (ValueError, TypeError, KeyError) as exc:
            raise VulnScoutError("Invalid dependency graph response for the requested variant.") from exc
        return graph

    def get_merged_context(self, project_id: str, variant_id: str) -> dict:
        """GET /api/context?project_id=<project_id>&variant_id=<variant_id>.

        Returns the merged project + variant context view.
        """
        url = f"{self.base_url}/api/context"
        params = {"project_id": project_id, "variant_id": variant_id}
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_package_source_files(self, variant_id: str, package_id: str) -> dict:
        """Read active, variant-scoped recorded files using the exact public package ID."""
        if not variant_id or not package_id:
            raise VulnScoutError("A variant scope and exact package ID are required.")
        try:
            with httpx.Client(timeout=30) as http:
                response = http.get(f"{self.base_url}/api/packages", params={
                    "variant_id": variant_id, "package_id": package_id, "include_source_files": "true",
                })
        except httpx.RequestError as exc:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}") from exc
        if not response.is_success:
            try:
                message = response.json().get("error", response.text)
            except (ValueError, AttributeError):
                message = response.text
            raise VulnScoutError(message)
        try:
            rows = response.json()
            if not isinstance(rows, list):
                raise ValueError
            if not rows:
                raise VulnScoutError("Package not found in the selected variant; use its exact package ID.")
            if len(rows) != 1 or rows[0]["id"] != package_id:
                raise ValueError
            package = rows[0]
            files = package["source_files"]
            if files is not None and not isinstance(files, list):
                raise ValueError
            for file in files or []:
                if (file["variant_id"] != variant_id
                        or not all(isinstance(file[key], str) for key in (
                            "spdx_id", "path", "document_id", "document_name", "scan_id", "variant_name",
                        ))
                        or not isinstance(file["properties"], dict) or not isinstance(file["builds"], list)):
                    raise ValueError
            count = package["source_file_count"]
            if (count is not None and (type(count) is not int or count < 0)
                    or type(package["compiled_source_file_count"]) is not int
                    or package["compiled_source_file_count"] < 0
                    or not isinstance(package["compiled_sources_complete"], bool)):
                raise ValueError
        except (ValueError, TypeError, KeyError) as exc:
            raise VulnScoutError("Invalid recorded file evidence response for the requested variant/package.") from exc
        return package

    def get_package_health(self, variant_id: str, package_id: str) -> dict:
        """GET /api/packages/health for one exact package ID in one variant, including every Scorecard check."""
        if not variant_id or not package_id:
            raise VulnScoutError("A variant scope and exact package ID are required.")
        try:
            with httpx.Client(timeout=30) as http:
                response = http.get(f"{self.base_url}/api/packages/health",
                                    params={"variant_id": variant_id, "package_id": package_id})
        except httpx.RequestError as exc:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}") from exc
        if not response.is_success:
            try:
                message = response.json().get("error", response.text)
            except (ValueError, AttributeError):
                message = response.text
            raise VulnScoutError(message)
        try:
            data = response.json()
            if not isinstance(data, dict) or not isinstance(data["packages"], dict):
                raise ValueError
        except (ValueError, KeyError) as exc:
            raise VulnScoutError("Invalid package health response.") from exc
        return data

    def get_project_context(self, project_id: str) -> dict:
        """GET /api/projects/<project_id>/context."""
        url = f"{self.base_url}/api/projects/{project_id}/context"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_codebase_source(self, variant_id: str, file_id: str, params: dict) -> dict:
        """Browse a stored reference through HTTP, never the MCP host filesystem."""
        url = (f"{self.base_url}/api/variants/{quote(variant_id, safe='')}/context/files/"
               f"{quote(file_id, safe='')}/source")
        return self._source_request(params.get("operation", "list"), "GET", url, 30, params=params,
                                    upload=not file_id.startswith("mount:"))

    def run_codebase_shell(self, variant_id: str, file_id: str, command: str, folder: str = "") -> dict:
        """Run a bounded read-only worker for a selected variant source."""
        url = f"{self.base_url}/api/variants/{quote(variant_id, safe='')}/context/shell"
        return self._source_request("shell", "POST", url, 70,
                                    json={"file_id": file_id, "command": command, "folder": folder})

    def _source_request(self, operation: str, method: str, url: str, timeout: int, *, upload: bool = False,
                        **kwargs) -> dict:
        try:
            with httpx.Client(timeout=timeout) as http:
                response = http.request(method, url, **kwargs)
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url} for {operation}: {exc}") from exc
        except httpx.ReadTimeout as exc:
            message = f"{operation} response timed out after {timeout}s; lookup incomplete, not absence."
            raise VulnScoutError(f"{message} {timeout_recovery(operation, upload=upload)}".rstrip()) from exc
        except httpx.RequestError as exc:
            raise VulnScoutError(f"{operation} request failed ({type(exc).__name__}); lookup incomplete.") from exc
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except ValueError:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def _send(self, method: str, url: str, **kwargs) -> httpx.Response:
        try:
            with httpx.Client(timeout=30) as http:
                response = http.request(method, url, **kwargs)
        except httpx.RequestError as exc:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}") from exc
        if response.is_success:
            return response
        try:
            error_msg = response.json().get("error", response.text)
        except ValueError:
            error_msg = response.text
        if response.status_code == 409:
            raise VulnScoutConflict(error_msg)
        raise VulnScoutError(error_msg)

    def _variant_context_url(self, variant_id: str, suffix: str) -> str:
        return f"{self.base_url}/api/variants/{quote(variant_id, safe='')}/context/{suffix}"

    def get_context_draft(self, variant_id: str) -> Optional[dict]:
        """GET the variant's pending AI draft; None when there is none."""
        response = self._send("GET", self._variant_context_url(variant_id, "draft"))
        return None if response.status_code == 204 else response.json()

    def put_context_draft(self, variant_id: str, body: dict) -> dict:
        """PUT an AI draft for review; raises VulnScoutConflict when the saved context moved."""
        if variant_id in self.import_revisions:
            body = {**body, "import_revision": self.import_revisions[variant_id]}
        response = self._send("PUT", self._variant_context_url(variant_id, "draft"), json=body)
        return response.json()

    def get_import_source(self, variant_id: str, params: dict, *, new_import: bool = False) -> dict:
        """List, read or search the document uploaded for an AI draft."""
        if not new_import and variant_id in self.import_revisions:
            params = {**params, "revision": self.import_revisions[variant_id]}
        response = self._send("GET", self._variant_context_url(variant_id, "import-source/source"), params=params)
        source = response.json()
        if new_import:
            self.import_revisions[variant_id] = source["revision"]
        revision = self.import_revisions.setdefault(variant_id, source["revision"])
        if revision != source["revision"]:
            raise VulnScoutConflict("The import source changed. Start a new import.")
        return source

    def update_project_context(self, project_id: str, description: str | None) -> dict:
        """PUT /api/projects/<project_id>/context."""
        url = f"{self.base_url}/api/projects/{project_id}/context"
        try:
            with httpx.Client() as http:
                response = http.put(url, json={"description": description})
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def update_variant_context(self, variant_id: str, fields: dict) -> dict:
        """PUT /api/variants/<variant_id>/context."""
        url = f"{self.base_url}/api/variants/{variant_id}/context"
        try:
            with httpx.Client() as http:
                response = http.put(url, json=fields)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def update_assessment(self, assessment_id: str, payload: dict) -> dict:
        """PATCH /api/assessments/<assessment_id>.

        Returns the parsed JSON response on success.
        Raises VulnScoutError on non-2xx response or connection failure.
        """
        url = f"{self.base_url}/api/assessments/{assessment_id}"
        try:
            with httpx.Client() as http:
                response = http.patch(url, json=payload)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_vulnerability(self, vuln_id: str, variant_id: str | None = None) -> dict:
        """GET /api/vulnerabilities/<vuln_id>, optionally scoped by variant_id.

        When variant_id is provided, the response's severity/effort fields are
        overridden with variant-scoped values.
        Returns the parsed JSON response on success.
        Raises VulnScoutError on non-2xx response or connection failure.
        """
        url = f"{self.base_url}/api/vulnerabilities/{vuln_id}"
        params = {"variant_id": variant_id} if variant_id is not None else None
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_vulnerabilities(
        self,
        *,
        variant_id: str | None = None,
        project_id: str | None = None,
        response_format: str = "list",
    ) -> list | dict:
        """GET /api/vulnerabilities with optional variant/project scoping."""
        url = f"{self.base_url}/api/vulnerabilities"
        params: dict[str, str] = {"format": response_format}
        if variant_id is not None:
            params["variant_id"] = variant_id
        if project_id is not None:
            params["project_id"] = project_id
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_vulnerability_for_variant(self, vuln_id: str, variant_id: str,
                                      agent_scoped: bool = False) -> dict:
        """Return one vulnerability with variant-scoped fields applied."""
        url = f"{self.base_url}/api/vulnerabilities/{vuln_id}"
        params = {"variant_id": variant_id}
        if agent_scoped:
            params["agent_scoped"] = "1"
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        payload = response.json()
        if not isinstance(payload, dict):
            raise VulnScoutError("Unexpected vulnerability payload")
        return payload

    def list_assessments_by_vuln(self, vuln_id: str, project_id: str | None = None) -> list:
        """GET /api/vulnerabilities/<vuln_id>/assessments."""
        url = f"{self.base_url}/api/vulnerabilities/{vuln_id}/assessments"
        try:
            with httpx.Client() as http:
                response = http.get(url, params={"project_id": project_id} if project_id else None)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_custom_assessments(self, params: dict) -> list:
        """GET /api/custom-assessments with the given query parameters."""
        url = f"{self.base_url}/api/custom-assessments"
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def get_assessment_review(
        self,
        assessment_id: str,
        variant_id: str,
        finding_id: Optional[str] = None,
        package: Optional[str] = None,
    ) -> dict:
        """GET /api/assessments/<assessment_id>/review for one target.

        A review is scoped to one (variant_id, finding_id/package) target of
        the assessment, so variant_id plus finding_id or package is required.
        Returns an empty dict when no review exists for that target, so
        callers can treat "no review" as an ordinary outcome rather than an
        error.
        """
        url = f"{self.base_url}/api/assessments/{assessment_id}/review"
        params: dict = {"variant_id": variant_id}
        if finding_id:
            params["finding_id"] = finding_id
        if package:
            params["package"] = package
        try:
            with httpx.Client() as http:
                response = http.get(url, params=params)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if response.status_code == 404:
            return {}
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()

    def list_assessment_reviews(self, assessment_id: str) -> list:
        """GET /api/assessments/<assessment_id>/reviews — every review across all targets."""
        url = f"{self.base_url}/api/assessments/{assessment_id}/reviews"
        try:
            with httpx.Client() as http:
                response = http.get(url)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json().get("reviews", [])

    def write_assessment_review(self, assessment_id: str, payload: dict) -> dict:
        """PUT /api/assessments/<assessment_id>/review. Upserts the review."""
        url = f"{self.base_url}/api/assessments/{assessment_id}/review"
        try:
            with httpx.Client() as http:
                response = http.put(url, json=payload)
        except httpx.RequestError:
            raise VulnScoutError(f"Could not connect to VulnScout at {self.base_url}")
        if not response.is_success:
            try:
                error_msg = response.json().get("error", response.text)
            except Exception:
                error_msg = response.text
            raise VulnScoutError(error_msg)
        return response.json()


class ScopedVulnScoutClient(VulnScoutClient):
    """Enforce the server-validated agent turn scope for every exposed tool."""

    def __init__(self, base_url: str, scope: dict):
        super().__init__(base_url)
        self.project_ids = frozenset(scope["project_ids"])
        self.variant_ids = frozenset(scope["variant_ids"])
        self.import_revisions = dict(scope.get("import_revisions") or {})
        self._fixed_import_variants = frozenset(self.import_revisions)
        # CLI assessment turns may only write their selected (vulnerability, variant, package) targets.
        self.write_targets = frozenset(
            (target["vuln_id"], target["variant_id"], target["package"]) for target in scope["write_targets"]
        ) if "write_targets" in scope else None
        # CLI review turns may only review their listed (assessment, variant, package|finding) targets.
        self.review_targets = frozenset(
            self._review_key(t["assessment_id"], t["variant_id"], kind, t.get(kind_field))
            for t in scope["review_targets"]
            for kind, kind_field in (("package", "package"), ("finding", "finding_id"))
            if t.get(kind_field)
        ) if "review_targets" in scope else None

    @staticmethod
    def _review_key(assessment_id: str, variant_id: Optional[str], kind: str, value: str) -> tuple:
        return (str(assessment_id).lower(), str(variant_id).lower(), kind,
                str(value) if kind == "package" else str(value).lower())

    def _project(self, project_id: str) -> None:
        if project_id not in self.project_ids:
            raise VulnScoutError("Project is outside the current agent scope.")

    def _variant(self, variant_id: str) -> None:
        if variant_id not in self.variant_ids:
            raise VulnScoutError("Variant is outside the current agent scope.")

    def _assessment(self, assessment: dict, *, for_update: bool = False) -> dict:
        targets = assessment.get("targets") or []
        scoped = [target for target in targets if target.get("variant_id") in self.variant_ids]
        if not scoped or (for_update and len(scoped) != len(targets)):
            raise VulnScoutError("Assessment is outside the current agent scope.")
        result = dict(assessment)
        result["targets"] = scoped
        result["variant_ids"] = sorted({target["variant_id"] for target in scoped})
        result["variant_id"] = result["variant_ids"][0] if len(result["variant_ids"]) == 1 else None
        result["packages"] = list(dict.fromkeys(target["package"] for target in scoped if target.get("package")))
        result["project_id"] = next(iter(self.project_ids)) if len(self.project_ids) == 1 else None
        result.pop("vuln_texts", None)
        for key in ("reviews", "target_reviews"):
            if key in result:
                result[key] = [row for row in result[key] if row.get("variant_id") in self.variant_ids]
        return result

    def list_projects(self) -> list:
        return [row for row in super().list_projects() if row.get("id") in self.project_ids]

    def list_variants(self) -> list:
        return [row for row in super().list_variants() if row.get("id") in self.variant_ids]

    def list_variants_by_project(self, project_id: str) -> list:
        self._project(project_id)
        return [row for row in super().list_variants_by_project(project_id)
                if row.get("id") in self.variant_ids]

    def get_project_context(self, project_id: str) -> dict:
        self._project(project_id)
        return super().get_project_context(project_id)

    def get_merged_context(self, project_id: str, variant_id: str) -> dict:
        self._project(project_id)
        self._variant(variant_id)
        return super().get_merged_context(project_id, variant_id)

    def get_codebase_source(self, variant_id: str, file_id: str, params: dict) -> dict:
        self._variant(variant_id)
        return super().get_codebase_source(variant_id, file_id, params)

    def run_codebase_shell(self, variant_id: str, file_id: str, command: str, folder: str = "") -> dict:
        self._variant(variant_id)
        return super().run_codebase_shell(variant_id, file_id, command, folder)

    def get_context_draft(self, variant_id: str) -> Optional[dict]:
        self._variant(variant_id)
        return super().get_context_draft(variant_id)

    def put_context_draft(self, variant_id: str, body: dict) -> dict:
        self._variant(variant_id)
        return super().put_context_draft(variant_id, body)

    def get_import_source(self, variant_id: str, params: dict, *, new_import: bool = False) -> dict:
        self._variant(variant_id)
        if new_import and variant_id in self._fixed_import_variants:
            raise VulnScoutError("A queued import cannot switch documents. Start a new import from the AI Context page.")
        return super().get_import_source(variant_id, params, new_import=new_import)

    def get_dependency_graph(self, variant_id: str) -> dict:
        self._variant(variant_id)
        return super().get_dependency_graph(variant_id)

    def get_package_source_files(self, variant_id: str, package_id: str) -> dict:
        self._variant(variant_id)
        return super().get_package_source_files(variant_id, package_id)

    def get_package_health(self, variant_id: str, package_id: str) -> dict:
        self._variant(variant_id)
        return super().get_package_health(variant_id, package_id)

    def update_project_context(self, project_id: str, description: str | None) -> dict:
        self._project(project_id)
        if not {row["id"] for row in super().list_variants_by_project(project_id)} <= self.variant_ids:
            raise VulnScoutError("Select the entire project before changing its shared context.")
        return super().update_project_context(project_id, description)

    def update_variant_context(self, variant_id: str, fields: dict) -> dict:
        self._variant(variant_id)
        return super().update_variant_context(variant_id, fields)

    def get_assessment(self, assessment_id: str) -> dict:
        return self._assessment(super().get_assessment(assessment_id))

    def update_assessment(self, assessment_id: str, payload: dict) -> dict:
        self._assessment(super().get_assessment(assessment_id), for_update=True)
        result = super().update_assessment(assessment_id, {
            **payload, "allowed_variant_ids": sorted(self.variant_ids),
        })
        if "assessment" in result:
            result["assessment"] = self._assessment(result["assessment"])
        return result

    def write_assessment(self, vuln_id: str, payload: dict) -> dict:
        targets = payload.get("targets") or []
        ids = [target.get("variant_id") for target in targets] if targets else (
            payload.get("variant_ids") or [payload.get("variant_id")]
        )
        if not ids:
            raise VulnScoutError("Assessment targets require a scoped variant.")
        for variant_id in ids:
            self._variant(variant_id)
        if self.write_targets is not None:
            if targets:
                pairs = [(target.get("package"), target.get("variant_id")) for target in targets]
            else:
                pairs = [(package, variant_id) for package in payload.get("packages") or [] for variant_id in ids]
            if not pairs or any((vuln_id, variant_id, package) not in self.write_targets
                                for package, variant_id in pairs):
                raise VulnScoutError("Assessment target is outside the targets of this assessment run.")
        result = super().write_assessment(vuln_id, {**payload, "ai_generated": True})
        if "assessment" in result:
            result["assessment"] = self._assessment(result["assessment"])
        result["replaced"] = [
            {**row, "variant_ids": [variant_id for variant_id in row.get("variant_ids") or []
                                     if variant_id in self.variant_ids]}
            for row in result.get("replaced") or []
            if any(variant_id in self.variant_ids for variant_id in row.get("variant_ids") or [])
        ]
        return result

    def list_assessments_by_vuln(self, vuln_id: str, project_id: str | None = None) -> list:
        if project_id:
            self._project(project_id)
        scoped_project = next(iter(self.project_ids)) if len(self.project_ids) == 1 else None
        rows = super().list_assessments_by_vuln(vuln_id, project_id=scoped_project)
        results = []
        for row in rows:
            try:
                results.append(self._assessment(row))
            except VulnScoutError:
                continue
        return results

    def get_vulnerability(self, vuln_id: str, variant_id: str | None = None) -> dict:
        if variant_id is None:
            raise VulnScoutError("A scoped variant is required for vulnerability details.")
        return self.get_vulnerability_for_variant(vuln_id, variant_id)

    def list_vulnerabilities(self, *, variant_id: str | None = None,
                             project_id: str | None = None, response_format: str = "list") -> list | dict:
        if variant_id:
            self._variant(variant_id)
        elif project_id:
            self._project(project_id)
            if not {row["id"] for row in super().list_variants_by_project(project_id)} <= self.variant_ids:
                raise VulnScoutError("Specify an allowed variant for a partial project scope.")
        else:
            raise VulnScoutError("A scoped project or variant is required.")
        return super().list_vulnerabilities(variant_id=variant_id, project_id=project_id,
                                            response_format=response_format)

    def get_vulnerability_for_variant(self, vuln_id: str, variant_id: str) -> dict:
        self._variant(variant_id)
        return super().get_vulnerability_for_variant(vuln_id, variant_id, agent_scoped=True)

    def list_custom_assessments(self, params: dict) -> list:
        params = dict(params)
        if params.get("variant_id"):
            self._variant(params["variant_id"])
        elif not self.variant_ids:
            return []
        else:
            params["variant_id"] = sorted(self.variant_ids)
        if params.get("project_id"):
            self._project(params["project_id"])
        rows = super().list_custom_assessments(params)
        results = []
        for row in rows:
            try:
                results.append(self._assessment(row))
            except VulnScoutError:
                continue
        return results

    def get_assessment_review(self, assessment_id: str, variant_id: str,
                              finding_id: Optional[str] = None, package: Optional[str] = None) -> dict:
        self._variant(variant_id)
        self.get_assessment(assessment_id)
        return super().get_assessment_review(assessment_id, variant_id, finding_id, package)

    def list_assessment_reviews(self, assessment_id: str) -> list:
        self.get_assessment(assessment_id)
        return [row for row in super().list_assessment_reviews(assessment_id)
                if row.get("variant_id") in self.variant_ids]

    def write_assessment_review(self, assessment_id: str, payload: dict) -> dict:
        self._variant(payload.get("variant_id"))
        if self.review_targets is not None:
            variant_id = payload.get("variant_id")
            keys = [self._review_key(assessment_id, variant_id, kind, payload[field])
                    for kind, field in (("package", "package"), ("finding", "finding_id")) if payload.get(field)]
            if not any(key in self.review_targets for key in keys):
                raise VulnScoutError("Review target is outside the targets of this review run.")
        self.get_assessment(assessment_id)
        return super().write_assessment_review(assessment_id, payload)
