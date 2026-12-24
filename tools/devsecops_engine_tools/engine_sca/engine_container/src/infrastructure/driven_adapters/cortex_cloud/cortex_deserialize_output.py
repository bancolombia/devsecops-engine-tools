import json
from datetime import datetime, timezone

from devsecops_engine_tools.engine_sca.engine_container.src.domain.model.context_container import (
    ContextContainer,
)
from devsecops_engine_tools.engine_utilities.utils.palo_alto_utils import (
    get_palo_alto_context_from_data,
    get_palo_alto_findings_from_data,
)

XDM_NORMALIZED_FIELDS = "xdm.finding.normalized_fields"


def _first_truthy_value(data, *keys, default=None):
    for key in keys:
        value = data.get(key)
        if value:
            return value
    return default


def _normalize_vulnerability(vulnerability):
    fix_versions = _first_truthy_value(vulnerability, "fixVersions", "fixedVersions", default=[])
    if isinstance(fix_versions, str):
        fix_versions = [fix_versions]
    fixed_version = ", ".join(str(version) for version in fix_versions) or "unknown"
    status = _first_truthy_value(vulnerability, "status", "vulnerabilityStatus")
    if not status and fixed_version != "unknown":
        status = f"fixed in {fixed_version}"

    return {
        "id": _first_truthy_value(
            vulnerability, "cveId", "vulnerabilityId", "id", default=vulnerability.get("id", "unknown")
        ),
        "cwe": _first_truthy_value(vulnerability, "cweId", "cwe", default=vulnerability.get("cwe", "unknown")),
        "vendorId": vulnerability.get("vendorId", "unknown"),
        "severity": vulnerability.get("severity", "unknown"),
        "status": status if status else "unknown",
        "link": _first_truthy_value(vulnerability, "link", "url", default=vulnerability.get("url")),
        "cvss": _first_truthy_value(vulnerability, "cvss", "cvssScore", default=vulnerability.get("cvssScore")),
        "vector": _first_truthy_value(
            vulnerability, "vector", "cvssVector", default=vulnerability.get("cvssVector", "unknown")
        ),
        "description": vulnerability.get("description", "unknown"),
        "packageName": _first_truthy_value(
            vulnerability, "packageName", "package", default=vulnerability.get("package", "unknown")
        ),
        "packageVersion": _first_truthy_value(
            vulnerability,
            "packageVersion",
            "installedVersion",
            default=vulnerability.get("installedVersion", "unknown"),
        ),
        "publishedDate": vulnerability.get("publishedDate") or "",
        "discoveredDate": _first_truthy_value(
            vulnerability, "discoveredDate", "lastModifiedDate", default=vulnerability.get("lastModifiedDate")
        ),
        "layerInstruction": vulnerability.get("layerInstruction", ""),
        "packagePath": vulnerability.get("packagePath", ""),
        "type": vulnerability.get("type", ""),
    }


def _epoch_to_iso(value, milliseconds=False):
    if not value:
        return None
    seconds = value / 1000 if milliseconds else value
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()


def _from_xdm_finding(finding):
    fields = finding[XDM_NORMALIZED_FIELDS]
    module_finding_parts = finding.get("module_finding_id", "").split(" | ")
    package_path = module_finding_parts[1].strip() if len(module_finding_parts) > 2 else ""
    layer_id = fields.get("xdm.software_package.layer_id")
    return {
        "cveId": fields.get("xdm.vulnerability.cve_id"),
        "severity": fields.get("xdm.vulnerability.severity", "unknown"),
        "status": fields.get("xdm.vulnerability.status"),
        "link": fields.get("xdm.vulnerability.cve_vendor_link"),
        "cvssScore": fields.get("xdm.vulnerability.cvss_score"),
        "cvssVector": fields.get("xdm.vulnerability.cvss_vector") or "unknown",
        "description": finding.get("xdm.finding.description", "unknown"),
        "packageName": fields.get("xdm.software_package.id", "unknown"),
        "packageVersion": fields.get("xdm.software_package.version", "unknown"),
        "fixVersions": fields.get("xdm.vulnerability.fix_versions"),
        "publishedDate": _epoch_to_iso(fields.get("xdm.vulnerability.publish_date")),
        "discoveredDate": _epoch_to_iso(
            finding.get("xdm.finding.observation_time"), milliseconds=True
        ),
        # Cortex exposes the layer digest, not the Dockerfile instruction.
        "layerInstruction": f"Layer ID: {layer_id}" if layer_id else "",
        "packagePath": package_path or fields.get("xdm.file.path", ""),
        "type": fields.get("xdm.software_package.type", ""),
    }


def _is_vulnerability(value):
    has_identifier = any(key in value for key in ("cveId", "vulnerabilityId", "id"))
    has_package = any(key in value for key in ("packageName", "package", "packageVersion"))
    return has_identifier and has_package


def _find_in_dict(value, found):
    normalized_fields = value.get(XDM_NORMALIZED_FIELDS)
    if isinstance(normalized_fields, dict):
        if normalized_fields.get("xdm.vulnerability.cve_id"):
            found.append(_from_xdm_finding(value))
        return
    if _is_vulnerability(value):
        found.append(value)
        return
    for nested in value.values():
        _find_vulnerabilities(nested, found)


def _find_vulnerabilities(value, found):
    if isinstance(value, dict):
        _find_in_dict(value, found)
    elif isinstance(value, list):
        for nested in value:
            _find_vulnerabilities(nested, found)


def normalize_cortex_output(data):
    if not isinstance(data, dict) or not any(
        key in data
        for key in ("scannersResults", "results", "vulnerabilities", "findings", "analysis")
    ):
        raise ValueError("Unsupported Cortex Cloud scan result format")

    if "results" in data:
        return data

    vulnerabilities = []
    _find_vulnerabilities(data, vulnerabilities)
    target_image = (
        data.get("imageName") or data.get("asset_name") or data.get("image") or data.get("target", "unknown")
    )
    distro = data.get("distro") or data.get("os", "unknown")
    return {
        "results": [
            {
                "id": data.get("image_id", ""),
                "name": target_image,
                "distro": distro,
                "vulnerabilities": [_normalize_vulnerability(item) for item in vulnerabilities],
            }
        ]
    }


def _normalize_cortex_output(path_file_results):
    with open(path_file_results, "r", encoding="utf-8") as result_file:
        return normalize_cortex_output(json.load(result_file))


class CortexDeserealizator:
    def get_list_findings(self, image_scanned, module="engine_container"):
        data = _normalize_cortex_output(image_scanned)
        return get_palo_alto_findings_from_data(data, module, "CortexCloud")

    def get_container_context_from_results(self, path_file_results: str) -> list[ContextContainer]:
        data = _normalize_cortex_output(path_file_results)
        return get_palo_alto_context_from_data(data, "CortexCloud")