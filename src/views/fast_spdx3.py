# Copyright (C) 2026 Savoir-faire Linux, Inc.
# SPDX-License-Identifier: GPL-3.0-only

from typing import Dict, List, Optional, Any
import logging
import re
from datetime import datetime
from ..models.package import Package
from ..models.vulnerability import Vulnerability, CVSS
from ..models.assessment import Assessment
from ..controllers import ControllersCache, VulnerabilitiesController, PackagesController, AssessmentsController


class FastSPDX3:
    """
    FastSPDX3 class to handle SPDX 3.0 SBOM and parse it.
    Uses a lightweight approach similar to FastSPDX for parsing SPDX 3.0 files.
    """

    logger = logging.getLogger(__name__)

    # Types of VEX assessment relationships in SPDX 3.0
    ASSESSMENT_TYPES = {
        'security_VexNotAffectedVulnAssessmentRelationship',
        'security_VexAffectedVulnAssessmentRelationship',
        'security_VexFixedVulnAssessmentRelationship',
        'security_VexUnderInvestigationVulnAssessmentRelationship',
    }

    # statusNotes written by Yocto's SPDX 3 export for Unpatched (untriaged) CVEs
    YOCTO_UNTRIAGED_NOTES = {'no-version-ranges', 'version-in-range'}
    # Tools (createdUsing) that generate Yocto's SPDX 3 VEX relationships,
    # optionally suffixed with a version such as oe-spdx-creator_1_0
    YOCTO_TOOL_RE = re.compile(r'^(?:sbom-cve-check|oe-spdx-creator)(?:_\d+)*$')

    # Map from SPDX VEX justification types to internal representation
    JUSTIFICATION_MAP = {
        "vulnerableCodeNotPresent": "vulnerable_code_not_present",
        "componentNotPresent": "component_not_present",
        "vulnerableCodeNotInExecutePath": "vulnerable_code_not_in_execute_path",
        "vulnerableCodeCannotBeControlledByAdversary": "vulnerable_code_cannot_be_controlled_by_adversary",
        "inlineMitigationsAlreadyExist": "inline_mitigations_already_exist",
    }

    CVSS_ASSESSMENT_TYPES = {
        'security_CvssV2VulnAssessmentRelationship',
        'security_CvssV3VulnAssessmentRelationship',
        'security_CvssV4VulnAssessmentRelationship',
    }

    _UPSTREAM_REF_TYPES = frozenset({'vcs', 'sourceArtifact', 'altDownloadLocation'})

    def __init__(self, controllers: ControllersCache):
        """
        Initialize the FastSPDX3 parser with controllers for packages, vulnerabilities, and assessments.

        Args:
            controllers: Dictionary containing controllers for packages, vulnerabilities, and assessments
        """
        self.packagesCtrl: PackagesController = controllers.packages
        self.vulnerabilitiesCtrl: VulnerabilitiesController = controllers.vulnerabilities
        self.assessmentsCtrl: AssessmentsController = controllers.assessments
        self.uri_to_package: Dict[str, str] = {}
        self._document_refs: Dict[str, str] = {}
        self.uri_to_vulnerability: Dict[str, str] = {}
        self._tool_names: Dict[str, str] = {}
        self._yocto_creation_infos: set = set()

    @staticmethod
    def find_spdx_version(spdx: Dict[str, Any]) -> Optional[str]:
        """
        Find the SPDX version from the document.
        """
        for item in spdx.get("@graph", []):
            if item.get("@type") == "CreationInfo" or item.get("type") == "CreationInfo":
                version = item.get("specVersion")
                if version:
                    return version

        return None

    @staticmethod
    def could_parse_spdx(spdx: Dict[str, Any]) -> bool:
        """
        Check if this parser can handle the SPDX document (version 3.x).

        Args:
            spdx: SPDX document dictionary

        Returns:
            True if the document version starts with "3", False otherwise
        """
        version = FastSPDX3.find_spdx_version(spdx)
        return bool(version and version.startswith("3"))

    def merge_components_into_controller(self, components_dict: Dict[str, Any]):
        """
        Extract package information from components objects and create Package objects.
        """
        self._document_refs = {}
        if not isinstance(components_dict, dict):
            return

        graph = components_dict.get("@graph", [])
        if not isinstance(graph, list):
            self.logger.warning("@graph is not a list")
            return

        if not graph:
            self.logger.warning("No @graph found in SPDX document")
            return

        include_sources = any(
            isinstance(item, dict) and item.get('type') == 'SoftwareAgent'
            and item.get('name') == 'West SPDX Generator'
            for item in graph
        )
        package_refs = []
        for component in graph:
            if not isinstance(component, dict):
                continue
            if component.get('type') != 'software_Package':
                continue
            primary_purpose = component.get('software_primaryPurpose', '').lower()
            if primary_purpose in {'development', 'documentation'} or (
                primary_purpose == 'source' and not include_sources
            ):
                continue

            package = self._convert_to_package(component)
            if not package:
                continue

            # Store mapping from URI to package ID
            spdx_id = component.get('spdxId')
            if spdx_id:
                self.uri_to_package[spdx_id] = package.string_id
                self._document_refs[spdx_id] = package.string_id
                package_refs.append(spdx_id)

            self.packagesCtrl.add(package)
        for spdx_id in package_refs:
            canonical_id = self.packagesCtrl.canonical_id(self.uri_to_package[spdx_id])
            self.uri_to_package[spdx_id] = canonical_id
            self._document_refs[spdx_id] = canonical_id
        self.merge_sources_into_controller(components_dict)

    def merge_sources_into_controller(self, document: Dict[str, Any]) -> None:
        """Follow Git source inputs through explicit build outputs, not runtime dependencies."""
        graph = [item for item in document.get("@graph", []) if isinstance(item, dict)]
        builds = {item['spdxId'] for item in graph
                  if item.get('type') == 'build_Build' and isinstance(item.get('spdxId'), str)}
        urls = {
            item['spdxId']: item['software_downloadLocation']
            for item in graph
            if item.get('type') == 'software_Package' and item.get('software_primaryPurpose', '').lower() == 'source'
            and isinstance(item.get('spdxId'), str) and isinstance(item.get('software_downloadLocation'), str)
        }
        derivations: set[tuple[str, str]] = set()
        inputs: set[tuple[str, str]] = set()
        for relation in graph:
            source = relation.get('from')
            targets = relation.get('to', [])
            if isinstance(targets, str):
                targets = [targets]
            if not isinstance(source, str) or not isinstance(targets, list):
                continue
            for target in targets:
                if not isinstance(target, str):
                    continue
                if relation.get('relationshipType') == 'hasInput':
                    inputs.add((source, target))
                elif relation.get('relationshipType') == 'hasOutput':
                    derivations.add((target, source))
        self.packagesCtrl.add_spdx3_sources(
            self._document_refs, self._namespace_map(graph), urls, derivations, inputs, builds,
        )

    def _convert_to_package(self, pkg_element: Dict[str, Any]) -> Optional[Package]:
        """
        Convert an SPDX 3.0 package dictionary to a VulnScout Package object.
        """

        def extract_value(fields: List[str]) -> Optional[str]:
            for f in fields:
                value = pkg_element.get(f)
                if isinstance(value, str):
                    return value
            return None

        name = extract_value(["name", "Name", "packageName", "PackageName"])
        version = extract_value(["versionInfo", "version", "software_packageVersion", "packageVersion"])

        if not name:
            self.logger.warning("Skipping SPDX package without a name: %s", pkg_element.get('spdxId'))
            return None

        pkg = Package(name, version or "", [], [])
        download = pkg_element.get('software_downloadLocation')
        if isinstance(download, str):
            pkg.add_source_url(download)
        pkg.add_upstream_url(download)
        pkg.add_upstream_url(pkg_element.get('software_homePage'))
        for reference in pkg_element.get('externalRef') or []:
            if isinstance(reference, dict) and reference.get('externalRefType') in self._UPSTREAM_REF_TYPES:
                locators = reference.get('locator')
                for locator in locators if isinstance(locators, list) else [locators]:
                    pkg.add_upstream_url(locator)

        cpes = self.extract_cpes(pkg_element)
        for cpe in cpes:
            pkg.add_cpe(cpe)

        for purl in self.extract_purls(pkg_element):
            pkg.add_purl(purl)
        pkg.add_fallback_identifiers()

        return pkg

    def extract_purl(self, element: Dict[str, Any]) -> Optional[str]:
        """Return the first PURL for callers expecting a single identifier."""
        purls = self.extract_purls(element)
        return purls[0] if purls else None

    def extract_purls(self, element: Dict[str, Any]) -> List[str]:
        """
        Extract Package URL (PURL) from SPDX element.

        SPDX 3 represents package URLs as ExternalIdentifier entries, which
        some producers (including Zephyr's SBOM generator) use instead of the
        legacy top-level properties.
        """
        purls = []
        for field in ('packageUrl', 'software_packageUrl'):
            value = element.get(field)
            if isinstance(value, str) and value and value not in purls:
                purls.append(value)

        external_identifiers = element.get('externalIdentifier')
        if isinstance(external_identifiers, list):
            for ext_id in external_identifiers:
                if not isinstance(ext_id, dict):
                    continue
                if ext_id.get('externalIdentifierType') in {'packageUrl', 'purl'}:
                    identifier = ext_id.get('identifier')
                    if isinstance(identifier, str) and identifier and identifier not in purls:
                        purls.append(identifier)
        return purls

    def extract_cpes(self, element: Dict[str, Any]) -> List[str]:
        """
        Extract CPE identifiers from an SPDX element.
        """
        external_identifiers = element.get('externalIdentifier')
        if not isinstance(external_identifiers, list):
            return []

        cpe_identifiers = []

        for ext_id in external_identifiers:
            if not isinstance(ext_id, dict):
                continue
            ext_id_type = ext_id.get('externalIdentifierType', '')
            if ext_id_type in {'cpe23', 'cpe22', 'cpe23Type', 'cpe22Type'}:
                cpe_id = ext_id.get('identifier')
                if isinstance(cpe_id, str) and cpe_id:
                    cpe_identifiers.append(cpe_id)

        return cpe_identifiers

    def merge_vulnerabilities_into_controller(self, vuln_dict: Dict[str, Any]):
        """
        Extract Vulnerability objects from SPDX graph elements.
        """
        self.uri_to_vulnerability = {}
        if not isinstance(vuln_dict, dict):
            self.logger.warning("Invalid SPDX document format")
            return

        graph = vuln_dict.get("@graph", [])
        if not isinstance(graph, list):
            self.logger.warning("@graph is not a list")
            return

        if not graph:
            return

        # Pre-build CVSS lookup so scores are available when vulnerabilities
        # are first persisted via add(), avoiding a costly re-persist pass.
        cvss_by_vuln = self._collect_cvss_from_graph(graph)

        self._extract_explicit_vulnerabilities(graph, cvss_by_vuln)

        self._extract_vulnerabilities_cvss(graph)

        self._process_package_vulnerability_relationships(graph)

        self._remove_vulnerabilities_without_packages()

    def _remove_vulnerabilities_without_packages(self):
        """
        Remove vulnerabilities that don't have any packages.
        """
        vulnerabilities_to_remove = []

        for vuln in self.vulnerabilitiesCtrl.vulnerabilities.values():
            if not vuln.packages:
                vulnerabilities_to_remove.append(vuln.id)

        for vuln_id in vulnerabilities_to_remove:
            self.vulnerabilitiesCtrl.remove(vuln_id)

    def _collect_cvss_from_graph(self, graph: List[Dict]) -> Dict[str, List["CVSS"]]:
        """Pre-scan the graph for CVSS assessment relationships.

        Returns a dict mapping CVE ID → list of CVSS objects so they can be
        registered on the Vulnerability *before* the initial ``add()`` call,
        ensuring the first DB persist already includes all CVSS data.
        """
        from collections import defaultdict
        result: Dict[str, list] = defaultdict(list)

        for element in graph:
            if not isinstance(element, dict):
                continue
            if element.get('type') not in self.CVSS_ASSESSMENT_TYPES:
                continue
            if element.get('relationshipType') != 'hasAssessmentFor':
                continue

            from_value = element.get('from')
            if not from_value:
                continue
            vuln_id = self._extract_cve_id(from_value)
            if not vuln_id:
                continue

            vector_string = element.get('security_vectorString', '')

            if element["type"] == "security_CvssV2VulnAssessmentRelationship":
                cvss_version = "2.0"
            else:
                match = self.CVSS_PATTERN.search(vector_string)
                if not match:
                    continue
                cvss_version = match.group(1)

            result[vuln_id].append(CVSS(
                cvss_version,
                vector_string,
                element.get('comment', 'unknown'),
                float(element.get('security_score', '0')),
                0.0,
                0.0,
            ))

        return dict(result)

    def _extract_explicit_vulnerabilities(self, graph: List[Dict],
                                          cvss_by_vuln: Optional[Dict[str, List["CVSS"]]] = None):
        """
        Extract vulnerabilities explicitly defined as security_Vulnerability elements.

        Structure example:
        {
            "type": "security_Vulnerability",
            "externalIdentifier": [
                {
                    "externalIdentifierType": "cve",
                    "identifier": "CVE-2023-XXXX",
                    "identifierLocator": ["https://..."]
                }
            ]
        }
        """
        for element in graph:
            if not isinstance(element, dict):
                continue
            if element.get('type') != 'security_Vulnerability':
                continue

            description = element.get('description', None)

            ext_ids = element.get('externalIdentifier', [])
            if not isinstance(ext_ids, list):
                continue
            for ext_id in ext_ids:
                if not isinstance(ext_id, dict):
                    continue
                if ext_id.get('externalIdentifierType') != 'cve':
                    continue

                cve_id = ext_id.get('identifier')
                if not cve_id:
                    continue
                if isinstance(element.get('spdxId'), str):
                    self.uri_to_vulnerability[element['spdxId']] = cve_id

                locators = ext_id.get('identifierLocator', [])
                if not isinstance(locators, list):
                    locators = []
                datasource = locators[0] if locators else "unknown"

                vulnerability = Vulnerability(cve_id, ["spdx3"], datasource, "unknown")

                # Add remaining locators as URLs
                for locator in locators[1:]:
                    if isinstance(locator, str):
                        vulnerability.add_url(locator)

                if description:
                    vulnerability.description = description

                # Register pre-collected CVSS scores so the initial add()
                # persist includes them, avoiding a separate re-persist pass.
                if cvss_by_vuln:
                    for cvss_obj in cvss_by_vuln.get(cve_id, []):
                        vulnerability.register_cvss(cvss_obj)

                self.vulnerabilitiesCtrl.add(vulnerability)

    CVSS_PATTERN = re.compile(r'CVSS:([\d.]+)')

    def _extract_vulnerabilities_cvss(self, graph: List[Dict]):
        """
        Extract CVSS explicitly defined as security_CvssVXVulnAssessmentRelationship elements.

        Structure example:
        {
            "type": "security_CvssV3VulnAssessmentRelationship",
            "spdxId": "http://...",
            "comment": "secalert@redhat.com",
            "creationInfo": "_:CreationInfo323",
            "from": "http://spdx.org/spdxdocs/.../vulnerability/CVE-2024-9407",
            "relationshipType": "hasAssessmentFor",
            "to": [
                "http://.../package/podman"
            ],
            "security_score": "4.7",
            "security_severity": "medium",
            "security_vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:L/A:N"
        }
        """
        modified_vulns: set[str] = set()
        for element in graph:
            if not isinstance(element, dict):
                continue
            if element.get('type') not in self.CVSS_ASSESSMENT_TYPES:
                continue
            if element.get('relationshipType') != 'hasAssessmentFor':
                continue

            from_value = element.get('from')
            if not from_value:
                continue
            vuln_id = self._extract_cve_id(from_value)
            if not vuln_id:
                continue

            vulnerability = self.vulnerabilitiesCtrl.get(vuln_id)
            if not vulnerability:
                continue

            vector_string = element.get('security_vectorString', '')

            if element["type"] == "security_CvssV2VulnAssessmentRelationship":
                cvss_version = "2.0"
            else:
                match = self.CVSS_PATTERN.search(vector_string)
                if not match:
                    self.logger.warning("Unknown CVSS version in vector string: %s", vector_string)
                    continue
                cvss_version = match.group(1)

            vulnerability.register_cvss(CVSS(
                cvss_version,
                vector_string,
                element.get('comment', 'unknown'),
                float(element.get('security_score', '0')),
                0.0,
                0.0,
            ))
            modified_vulns.add(vuln_id)

    def _process_package_vulnerability_relationships(self, graph: List[Dict]):
        """
        Process relationships that link packages to vulnerabilities, to update the Vulnerability objects.

        Example structure:
        {
            "type": "Relationship",
            "spdxId": "...",
            "from": "package_uri",
            "relationshipType": "hasAssociatedVulnerability",
            "to": ["vulnerability_uri1", "vulnerability_uri2"]
        }
        """
        for element in graph:
            if not isinstance(element, dict):
                continue
            if self.is_vex_relationship(element):
                vuln_id = self._extract_cve_id(element.get('from', ''))
                vulnerability = self.vulnerabilitiesCtrl.get(vuln_id) if vuln_id else None
                targets = element.get('to', [])
                if vulnerability is not None and isinstance(targets, list):
                    for target in targets:
                        package_id = self.uri_to_package.get(target) if isinstance(target, str) else None
                        if package_id:
                            vulnerability.add_package(package_id)
                continue
            if element.get('type') != 'Relationship':
                continue

            if element.get('relationshipType') != 'hasAssociatedVulnerability':
                continue

            package_uri = element.get('from')
            if not package_uri:
                continue

            vulnerability_uris = element.get('to', [])
            if not isinstance(vulnerability_uris, list) or not vulnerability_uris:
                continue

            # Get package ID from URI mapping
            package_id = self.uri_to_package.get(package_uri)
            if not package_id:
                self.logger.warning(f"Package URI {package_uri} not found in package mapping")
                continue

            for vuln_uri in vulnerability_uris:
                cve_id = self._extract_cve_id(vuln_uri)
                if not cve_id:
                    continue

                vulnerability = self.vulnerabilitiesCtrl.get(cve_id)
                if vulnerability:
                    vulnerability.add_package(package_id)

    CVE_PATTERN = re.compile(r'\bCVE-\d{4}-\d{4,}\b')

    def _extract_cve_id(self, text: str) -> Optional[str]:
        """Extract CVE ID from text string if present."""
        if not isinstance(text, str) or not text:
            return None
        if text in self.uri_to_vulnerability:
            return self.uri_to_vulnerability[text]

        match = self.CVE_PATTERN.search(text)
        if match:
            return match.group(0)

        return None

    def is_vex_relationship(self, rel: Dict[str, Any]) -> bool:
        """
        Check if a relationship element is a VEX relationship.
        """
        rel_type = rel.get("type", "")
        return rel_type in self.ASSESSMENT_TYPES

    def process_vex_relationships(self, spdx_dict: Dict[str, Any]):
        """
        Process VEX relationships from the SPDX document to create vulnerability assessments.
        """
        if not isinstance(spdx_dict, dict):
            self.logger.warning("Invalid SPDX document format")
            return

        graph = spdx_dict.get("@graph", [])
        if not isinstance(graph, list):
            self.logger.warning("@graph is not a list")
            return

        if not graph:
            return

        # Pre-warm the in-memory assessment index for all packages in this document,
        # filtered to the current variant, so that the deduplication check below is
        # variant-scoped and does not treat another variant's assessments as matches.
        self.assessmentsCtrl.warm_packages(self.uri_to_package.values())
        self._index_creation_infos(graph)

        for rel in graph:
            if not isinstance(rel, dict):
                continue
            if not self.is_vex_relationship(rel):
                continue

            assessment = self._parse_vex_relationship(rel)
            if assessment:
                # Skip if a compatible assessment already exists for this (vuln, pkg) pair
                # and the current variant — avoids overwriting re-processed or manually
                # updated assessments, matching the deduplication behaviour in YoctoVulns.
                found = False
                for pkg_id in assessment.packages:
                    for existing in self.assessmentsCtrl.gets_by_vuln_pkg(assessment.vuln_id, pkg_id):
                        if existing.is_compatible_status(assessment.status or ""):
                            found = True
                            break
                    if found:
                        break
                if not found:
                    self.assessmentsCtrl.add(assessment)

    def _index_creation_infos(self, graph: List[Any]) -> None:
        """Record which CreationInfo elements reference a Yocto tool in createdUsing."""
        self._tool_names = {
            e['spdxId']: e['name'] for e in graph
            if isinstance(e, dict) and e.get('type') == 'Tool'
            and isinstance(e.get('spdxId'), str) and isinstance(e.get('name'), str)
        }
        self._yocto_creation_infos = {
            e['@id'] for e in graph
            if isinstance(e, dict) and e.get('type') == 'CreationInfo'
            and isinstance(e.get('@id'), str) and self._created_by_yocto_tool(e)
        }

    def _created_by_yocto_tool(self, creation_info: Any) -> bool:
        """True when a CreationInfo (inline or by reference) lists a Yocto tool."""
        if isinstance(creation_info, str):
            return creation_info in self._yocto_creation_infos
        if not isinstance(creation_info, dict):
            return False
        tools = creation_info.get('createdUsing')
        if not isinstance(tools, list):
            return False
        for tool in tools:
            if isinstance(tool, dict):
                name = tool.get('name')
            else:
                name = self._tool_names.get(tool) if isinstance(tool, str) else None
            if isinstance(name, str) and self.YOCTO_TOOL_RE.match(name):
                return True
        return False

    def _is_yocto_untriaged(self, element: Dict[str, Any]) -> bool:
        notes = element.get('security_statusNotes')
        return (
            element.get('relationshipType') == 'affects'
            and isinstance(notes, str)
            and notes in self.YOCTO_UNTRIAGED_NOTES
            and self._created_by_yocto_tool(element.get('creationInfo'))
        )

    def _parse_vex_relationship(self, element: Dict[str, Any]) -> Optional[Assessment]:
        """
        Extract relevant information from VulnAssessmentRelationship element.
        """
        if 'from' not in element or 'to' not in element:
            return None

        from_value = element.get('from', '')  # vulnerability uri
        to_values = element.get('to', [])     # package uri
        if not isinstance(to_values, list):
            return None
        vuln_id = self._extract_cve_id(from_value)
        package_uri = to_values[0] if to_values else None

        if not vuln_id or not package_uri:
            return None

        package_id = self.uri_to_package.get(package_uri)
        if not package_id:
            self.logger.warning(f"Package URI {package_uri} not found in package mapping for assessment")
            return None

        assessment = Assessment.new_dto(vuln_id, [package_id])

        # Set status based on relationship type
        relationship_type = element.get('relationshipType', '')
        if relationship_type == 'doesNotAffect':
            assessment.set_status('not_affected')
        elif relationship_type == 'affects':
            # Yocto reports untriaged Unpatched CVEs as "affects" with a generated
            # actionStatement and a version-matching status note; these must stay
            # pending. The note alone is free text, so also require the relationship
            # to be created by a Yocto tool. Other producers omit the actionStatement
            # for the same case.
            has_action = isinstance(element.get('security_actionStatement'), str)
            assessment.set_status(
                'affected' if has_action and not self._is_yocto_untriaged(element) else 'under_investigation'
            )
        elif relationship_type == "fixedIn":
            assessment.set_status('fixed')
        elif relationship_type == "underInvestigationFor":
            assessment.set_status('under_investigation')

        raw_justification = element.get('security_justificationType')

        if raw_justification and raw_justification in self.JUSTIFICATION_MAP:
            assessment.set_justification(self.JUSTIFICATION_MAP[raw_justification])

        if element.get('security_impactStatement'):
            assessment.impact_statement = element.get("security_impactStatement", "")
        elif isinstance(element.get('description'), str):
            assessment.impact_statement = element['description']
        if isinstance(element.get('security_statusNotes'), str):
            assessment.set_status_notes(element['security_statusNotes'])
        if isinstance(element.get('security_actionStatement'), str):
            assessment.set_workaround(element['security_actionStatement'])
        timestamp = element.get('security_publishedTime')
        if isinstance(timestamp, str):
            try:
                assessment.timestamp = datetime.fromisoformat(timestamp)
            except ValueError:
                self.logger.warning("Invalid SPDX assessment published time: %r", timestamp)

        return assessment

    def _remove_vulnerabilities_without_assessments(self):
        """
        Remove vulnerabilities that don't have any assessments.
        Because report generation fails for vulnerabilities without assessments.
        """
        # Use the pre-built _by_vuln index for O(1) lookups instead of a
        # per-vulnerability gets_by_vuln() call that does a linear scan + DB query.
        vulns_with_assessments = set(self.assessmentsCtrl._by_vuln.keys())
        vulnerabilities_to_remove = [
            vid for vid in list(self.vulnerabilitiesCtrl.vulnerabilities.keys())
            if vid not in vulns_with_assessments
        ]

        for vuln_id in vulnerabilities_to_remove:
            self.vulnerabilitiesCtrl.remove(vuln_id)

    def parse_controllers_from_dict(self, spdx: Dict[str, Any]):
        """
        Parse only packages from SPDX 3 document.
        """
        self.merge_components_into_controller(spdx)

    def merge_dependencies_into_controller(self, spdx: Dict[str, Any]) -> None:
        graph = spdx.get('@graph', [])
        if not isinstance(graph, list):
            return
        edges: set[tuple[str, str, str, str]] = set()
        for relationship in graph:
            if not isinstance(relationship, dict) or relationship.get('type') not in (
                'Relationship', 'LifecycleScopedRelationship'
            ):
                continue
            relation = relationship.get('relationshipType')
            scope = relationship.get('scope')
            scope = scope if isinstance(scope, str) else ''
            source = relationship.get('from')
            targets = relationship.get('to')
            if not isinstance(source, str):
                continue
            if isinstance(targets, str):
                targets = [targets]
            if not isinstance(targets, list):
                continue
            for target in targets:
                if isinstance(target, str):
                    if relation in {'dependsOn', 'hasPrerequisite', 'hasOptionalDependency', 'hasProvidedDependency'}:
                        edges.add((source, target, relation, scope))
                    elif relation == 'dependencyOf':
                        edges.add((target, source, relation, scope))
        self.packagesCtrl.add_spdx3_dependencies(self._document_refs, self._namespace_map(graph), edges)

    def _namespace_map(self, graph: List[Dict[str, Any]]) -> Dict[str, str]:
        namespaces: Dict[str, str] = {}
        for element in graph:
            if not isinstance(element, dict) or element.get('type') != 'SpdxDocument':
                continue
            namespace_map = element.get('namespaceMap', [])
            if not isinstance(namespace_map, list):
                self.logger.warning("Skipping invalid SPDX namespaceMap")
                continue
            for entry in namespace_map:
                if (
                    isinstance(entry, dict) and isinstance(entry.get('prefix'), str)
                    and isinstance(entry.get('namespace'), str)
                ):
                    namespaces[entry['prefix']] = entry['namespace']
        return namespaces

    def parse_from_dict(self, spdx: Dict[str, Any]):
        """
        Read data from SPDX 3 format and populate controllers.
        """
        self.merge_components_into_controller(spdx)
        self.merge_dependencies_into_controller(spdx)
        self.merge_vulnerabilities_into_controller(spdx)
        self.process_vex_relationships(spdx)
        self._remove_vulnerabilities_without_assessments()
