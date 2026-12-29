import json
import subprocess
from unittest.mock import Mock, patch

import pytest

from devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan import (
    CortexCloudManagerScan,
    extract_scan_json,
)
from devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_deserialize_output import (
    CortexDeserealizator,
)


def test_run_tool_container_sca_uses_secret_manager_credentials_and_remote_version(tmp_path):
    result_file = tmp_path / "scan.json"
    scan_output = {"scannersResults": []}
    secret_tool = {"token_cortex": "api-token", "access_cortex": "api-key-id"}
    remote_config = {
        "CORTEX_CLOUD": {
            "CORTEX_API_URL": "https://cortex.example.test",
            "CORTEX_CLI_VERSION": "0.37.0",
        }
    }

    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.download_cortexcli",
        return_value="/tmp/cortexcli",
    ) as download, patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.ensure_hyperscan",
        side_effect=subprocess.CalledProcessError(100, ["apt-get"], output="APT failed"),
    ) as ensure_hyperscan, patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout=json.dumps(scan_output), stderr=""),
    ) as run, patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.logger.warning"
    ) as warning:
        manager = CortexCloudManagerScan()
        result, sbom = manager.run_tool_container_sca(
            remote_config,
            secret_tool,
            None,
            "biometriafacial:latest",
            str(result_file),
            None,
            {},
            False,
            "unix:///var/run/docker.sock",
        )

    download.assert_called_once_with("0.37.0")
    ensure_hyperscan.assert_called_once_with()
    warning.assert_called_once_with(
        "Could not install libhyperscan5 automatically: %s%s",
        ensure_hyperscan.side_effect,
        "\nAPT failed",
    )
    assert run.call_args.args[0] == [
        "/tmp/cortexcli",
        "--api-base-url",
        "https://cortex.example.test",
        "--api-key",
        "api-token",
        "--api-key-id",
        "api-key-id",
        "--soft-fail",
        "image",
        "scan",
        "--output-format",
        "json",
        "--docker-host",
        "unix:///var/run/docker.sock",
        "biometriafacial:latest",
    ]
    run.assert_called_once_with(
        run.call_args.args[0],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    saved_report = json.loads(result_file.read_text())
    assert saved_report["scannersResults"] == scan_output["scannersResults"]
    assert saved_report["results"][0]["vulnerabilities"] == []
    assert result == str(result_file)
    assert sbom is None


def test_run_tool_container_sca_uses_cli_credentials_without_secret_manager(tmp_path):
    result_file = tmp_path / "scan.json"
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.download_cortexcli",
        return_value="/tmp/cortexcli",
    ), patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.ensure_hyperscan",
    ), patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout=json.dumps({"scannersResults": []}), stderr=""),
    ) as run:
        result, sbom = CortexCloudManagerScan().run_tool_container_sca(
            {"CORTEX_CLOUD": {}},
            None,
            "api-key-id:api-key",
            "image:latest",
            str(result_file),
            None,
            {},
            False,
            None,
        )

    command = run.call_args.args[0]
    assert command[command.index("--api-key") + 1] == "api-key"
    assert command[command.index("--api-key-id") + 1] == "api-key-id"
    assert result == str(result_file)
    assert sbom is None


@pytest.mark.parametrize("credentials", ["malformed", ":api-key", "api-key-id:"])
def test_run_tool_container_sca_rejects_malformed_cli_credentials(credentials):
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.download_cortexcli"
    ) as download:
        with pytest.raises(ValueError, match="API_KEY_ID:API_KEY"):
            CortexCloudManagerScan().run_tool_container_sca(
                {}, None, credentials, "image", "result.json", None, {}, False, None
            )
    download.assert_not_called()


def test_run_tool_container_sca_writes_base_image_for_cortex_exclusions(tmp_path):
    result_file = tmp_path / "scan.json"
    report = {"results": [{"vulnerabilities": [{"id": "CVE-1"}, {"id": "CVE-2"}]}]}
    exclusions = {"All": {"CORTEX": [{"id": "CVE-1", "x86.image.name": ["base/image"]}]}}
    base_image = ((["base/image:1.0"], None),)
    manager = CortexCloudManagerScan()

    def fake_scan(*args):
        result_file.write_text(json.dumps(report))
        return str(result_file)

    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.download_cortexcli",
        return_value="/tmp/cortexcli",
    ), patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.ensure_hyperscan",
    ), patch.object(manager, "scan_image", side_effect=fake_scan):
        manager.run_tool_container_sca(
            {}, {"token_cortex": "token", "access_cortex": "id"}, None,
            "app:1", str(result_file), base_image, exclusions, False, None,
        )

    vulnerabilities = json.loads(result_file.read_text())["results"][0]["vulnerabilities"]
    assert vulnerabilities[0]["baseImage"] == "['base/image:1.0']"
    assert "baseImage" not in vulnerabilities[1]


def test_scan_image_uses_archive_option_for_compressed_images(tmp_path):
    result_file = tmp_path / "scan.json"
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout='{"scannersResults": []}', stderr=""),
    ) as run:
        result = CortexCloudManagerScan().scan_image(
            "/tmp/cortexcli",
            "image.tar.gz",
            str(result_file),
            {"CORTEX_CLOUD": {}},
            {"token_cortex": "token", "access_cortex": "id"},
            None,
            True,
        )

    assert run.call_args.args[0][-2:] == ["--archive", "image.tar.gz"]
    assert "--api-base-url" not in run.call_args.args[0]
    assert result == str(result_file)


def test_generate_sbom_uses_cyclonedx_output(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    manager = CortexCloudManagerScan()
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run"
    ) as run, patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.get_list_component",
        return_value=["component"],
    ) as parse_sbom:
        result = manager._generate_sbom(
            "/tmp/cortexcli",
            "biometriafacial:latest",
            {"CORTEX_CLOUD": {"CORTEX_CLI_VERSION": "0.37.0"}},
            {"token_cortex": "token", "access_cortex": "id"},
            None,
            False,
        )

    command = run.call_args.args[0]
    assert "--api-base-url" not in command
    assert command[command.index("image") : command.index("image") + 2] == ["image", "sbom"]
    assert command[command.index("--sbom-type") + 1] == "cyclonedx1.4"
    assert command[-1] == "biometriafacial:latest"
    parse_sbom.assert_called_once_with("biometriafacial_latest_SBOM.json", "cyclonedx_json")
    assert result == ["component"]


def test_run_tool_container_sca_requires_cortex_secrets():
    manager = CortexCloudManagerScan()
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.download_cortexcli"
    ) as download:
        try:
            manager.run_tool_container_sca({}, None, None, "image", "result.json", None, {}, False, None)
        except ValueError as error:
            assert "credentials" in str(error)
        else:
            raise AssertionError("Missing Cortex credentials should be rejected")
    download.assert_not_called()

@pytest.mark.parametrize(
    "prefix",
    [
        "",
        "\u200cUpdate available: CortexCLI 0.37.0 \u2192 0.111.0\u200c\n\n"
        "To update, run:\n"
        'crtx_resp=$(curl --fail "https://cortex.example.test/download-link")\n\n',
    ],
)
def test_scan_image_ignores_scan_intro_block(tmp_path, prefix):
    result_file = tmp_path / "scan.json"
    stdout = prefix + (
        '<SCAN_INTRO_START>{"imageName":"eclipse:test"}<SCAN_INTRO_END>\n'
        '{"asset_name":"eclipse:test","analysis":[]}'
    )
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout=stdout, stderr=""),
    ):
        result = CortexCloudManagerScan().scan_image(
            "/tmp/cortexcli",
            "eclipse:test",
            str(result_file),
            {"CORTEX_CLOUD": {}},
            {"token_cortex": "token", "access_cortex": "id"},
            None,
            False,
        )

    assert result == str(result_file)
    saved_report = json.loads(result_file.read_text())
    assert saved_report["asset_name"] == "eclipse:test"
    assert saved_report["analysis"] == []
    assert saved_report["results"][0]["name"] == "eclipse:test"
    assert saved_report["results"][0]["vulnerabilities"] == []


@pytest.mark.parametrize("has_vulnerabilities", [True, False])
def test_scan_image_saves_twistlock_compatible_report(tmp_path, has_vulnerabilities):
    result_file = tmp_path / "scan.json"
    xdm_finding = {
        "module_finding_id": "CVE-2026-85091::pkg:golang/zlib@1.3.2-r0 | /k8s-agent | asset",
        "xdm.finding.description": "Vulnerable zlib package",
        "xdm.finding.observation_time": 1796076072303,
        "xdm.finding.normalized_fields": {
            "xdm.vulnerability.cve_id": "CVE-2026-85091",
            "xdm.vulnerability.severity": "high",
            "xdm.vulnerability.cvss_score": 7.4,
            "xdm.vulnerability.cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H",
            "xdm.vulnerability.cve_vendor_link": "https://example.test/CVE-2026-85091",
            "xdm.vulnerability.fix_versions": ["1.3.2-r1"],
            "xdm.vulnerability.publish_date": 1788440780,
            "xdm.software_package.id": "zlib",
            "xdm.software_package.version": "1.3.2-r0",
            "xdm.software_package.layer_id": "sha256:layer",
            "xdm.software_package.type": "go",
        },
    }
    raw_report = {
        "asset_name": "eclipse:test",
        "image_id": "sha256:example",
        "analysis": [
            {
                "type": "Malware",
                "findings": [{"xdm.finding.normalized_fields": {"xdm.file.name": "example"}}],
            },
            {
                "type": "Vulnerability",
                "findings": [xdm_finding] if has_vulnerabilities else [],
            },
        ],
    }
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout=json.dumps(raw_report), stderr=""),
    ):
        result = CortexCloudManagerScan().scan_image(
            "/tmp/cortexcli", "eclipse:test", str(result_file),
            {}, {"token_cortex": "token", "access_cortex": "id"}, None, False,
        )

    assert result == str(result_file)
    saved_report = json.loads(result_file.read_text())
    assert {key: value for key, value in saved_report.items() if key != "results"} == raw_report
    image = saved_report["results"][0]
    assert image["id"] == "sha256:example"
    assert image["name"] == "eclipse:test"
    assert len(image["vulnerabilities"]) == int(has_vulnerabilities)
    deserializer = CortexDeserealizator()
    findings = deserializer.get_list_findings(result)
    contexts = deserializer.get_container_context_from_results(result)
    assert len(findings) == len(contexts) == int(has_vulnerabilities)
    if has_vulnerabilities:
        vulnerability = image["vulnerabilities"][0]
        assert vulnerability["id"] == "CVE-2026-85091"
        assert vulnerability["packageName"] == "zlib"
        assert vulnerability["packageVersion"] == "1.3.2-r0"
        assert vulnerability["severity"] == "high"
        assert vulnerability["cvss"] == 7.4
        assert vulnerability["vector"] == xdm_finding["xdm.finding.normalized_fields"]["xdm.vulnerability.cvss_vector"]
        assert vulnerability["link"] == "https://example.test/CVE-2026-85091"
        assert vulnerability["status"] == "fixed in 1.3.2-r1"
        assert vulnerability["publishedDate"] == "2026-09-03T13:06:20+00:00"
        assert vulnerability["discoveredDate"] == "2026-11-30T22:01:12.303000+00:00"
        assert vulnerability["layerInstruction"] == "Layer ID: sha256:layer"
        assert vulnerability["packagePath"] == "/k8s-agent"
        assert vulnerability["type"] == "go"
        assert findings[0].id == "CVE-2026-85091"
        assert contexts[0].fixed_version == "1.3.2-r1"


def test_scan_image_rejects_unsupported_report(tmp_path):
    result_file = tmp_path / "scan.json"
    with patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.subprocess.run",
        return_value=Mock(stdout='{"unexpected": []}', stderr=""),
    ), patch(
        "devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_cloud_manager_scan.logger"
    ) as logger:
        result = CortexCloudManagerScan().scan_image(
            "/tmp/cortexcli", "eclipse:test", str(result_file),
            {}, {"token_cortex": "token", "access_cortex": "id"}, None, False,
        )

    assert result is None
    assert not result_file.exists()
    assert "Unsupported Cortex Cloud" in str(logger.error.call_args.args[1])


@pytest.mark.parametrize(
    "stdout",
    [
        "Update available\n<SCAN_INTRO_START>{}<SCAN_INTRO_END>\n",
        'Update available\n<SCAN_INTRO_START>{}<SCAN_INTRO_END>\n{"asset_name":',
    ],
)
def test_extract_scan_json_rejects_missing_or_invalid_report(stdout):
    with pytest.raises(json.JSONDecodeError):
        extract_scan_json(stdout)
