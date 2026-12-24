import hashlib
import io
import os
import stat
import tarfile
import zipfile
from unittest.mock import Mock, patch

import pytest

from devsecops_engine_tools.engine_utilities.utils import cortexcli_utils
from devsecops_engine_tools.engine_utilities.utils.cortexcli_utils import download_cortexcli, ensure_hyperscan


@pytest.mark.parametrize("system,machine,extension,binary_name", [
    ("Linux", "x86_64", "tar.gz", "cortexcli"),
    ("Linux", "aarch64", "tar.gz", "cortexcli"),
    ("Darwin", "arm64", "tar.gz", "cortexcli"),
    ("Windows", "AMD64", "zip", "cortexcli.exe"),
])
@pytest.mark.parametrize("version,asset_prefix", [("v0.37.0", "v0.37.0"), ("0.111.0", "0.111.0")])
def test_download_public_release(
    tmp_path, monkeypatch, system, machine, extension, binary_name, version, asset_prefix
):
    monkeypatch.chdir(tmp_path)
    content = io.BytesIO()
    if extension == "zip":
        with zipfile.ZipFile(content, "w") as archive:
            archive.writestr(binary_name, b"binary")
    else:
        with tarfile.open(fileobj=content, mode="w:gz") as archive:
            member = tarfile.TarInfo(binary_name)
            member.size = 6
            archive.addfile(member, io.BytesIO(b"binary"))
    payload = content.getvalue()
    architecture = "amd64" if machine.lower() in ("amd64", "x86_64") else "arm64"
    asset = f"cortexcli-{asset_prefix}-{system.lower()}-{architecture}.{extension}"
    with patch("platform.system", return_value=system), patch("platform.machine", return_value=machine), patch(
        "requests.get", side_effect=[
            Mock(text=f"{hashlib.sha256(payload).hexdigest()}  {asset}\n"),
            Mock(content=payload),
        ]
    ) as get:
        binary_path = download_cortexcli(version)
        assert tmp_path.joinpath(binary_path).read_bytes() == b"binary"
        if os.name == "posix":
            assert stat.S_IMODE(os.stat(binary_path).st_mode) == 0o700
        assert get.call_args_list[1].args[0].endswith(asset)
        assert get.call_args_list[1].kwargs == {"timeout": 60}
        assert download_cortexcli(version.removeprefix("v")) == binary_path
        assert get.call_count == 2


def test_reject_invalid_checksum(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), patch(
        "requests.get", side_effect=[Mock(text="invalid  cortexcli-v0.37.0-linux-amd64.tar.gz"), Mock(content=b"corrupted")]
    ), pytest.raises(ValueError, match="checksum"):
        download_cortexcli("0.37.0")
    assert not list(tmp_path.rglob("cortexcli"))


def test_reject_asset_missing_from_checksums(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), patch(
        "requests.get", return_value=Mock(text="abc  cortexcli-0.111.0-darwin-arm64.tar.gz")
    ) as get, pytest.raises(ValueError, match="not found"):
        download_cortexcli("0.111.0")
    assert get.call_count == 1


@pytest.mark.parametrize("version", ["", "../0.37.0", "latest"])
def test_reject_invalid_version(version):
    with pytest.raises(ValueError, match="CORTEX_CLI_VERSION"):
        download_cortexcli(version)


def test_download_http_failure(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64"), patch(
        "requests.get", return_value=Mock(raise_for_status=Mock(side_effect=RuntimeError("download failed")))
    ), pytest.raises(RuntimeError, match="download failed"):
        download_cortexcli("0.37.0")


UBUNTU_RELEASE = {"ID": "ubuntu", "VERSION_CODENAME": "jammy"}


def _patch_hyperscan_environment(installed=False, euid=0, release=UBUNTU_RELEASE):
    return (
        patch("platform.system", return_value="Linux"),
        patch.object(cortexcli_utils, "_hyperscan_installed", return_value=installed),
        patch.object(cortexcli_utils.os, "geteuid", return_value=euid),
        patch.object(cortexcli_utils, "_os_release", return_value=release),
        patch.object(cortexcli_utils.shutil, "which", return_value="/usr/bin/tool"),
    )


@pytest.mark.parametrize("euid,expected_prefix", [(0, []), (1000, ["sudo", "-n"])])
def test_ensure_hyperscan_installs_from_official_ubuntu_sources(euid, expected_prefix):
    patches = _patch_hyperscan_environment(euid=euid)
    observed_permissions = []
    observed_sources = []

    def inspect_apt_command(command, **kwargs):
        sources_option = next(
            (option for option in command if option.startswith("Dir::Etc::sourcelist=")),
            None,
        )
        if sources_option is None:
            return
        sources_file = sources_option.split("=", 1)[1]
        with open(sources_file, encoding="utf-8") as source_file:
            observed_sources.append(source_file.read())
        observed_permissions.append(
            (
                stat.S_IMODE(os.stat(os.path.dirname(sources_file)).st_mode),
                stat.S_IMODE(os.stat(sources_file).st_mode),
            )
        )

    with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
        cortexcli_utils.subprocess, "run", side_effect=inspect_apt_command
    ) as run:
        ensure_hyperscan()

    commands = [call.args[0] for call in run.call_args_list]
    assert [command[len(expected_prefix)] for command in commands] == ["apt-get", "apt-get", "ldconfig"]
    assert all(command[: len(expected_prefix)] == expected_prefix for command in commands)
    assert "update" in commands[0]
    assert "Dir::Etc::sourceparts=-" in commands[0]
    assert commands[1][-1] == "libhyperscan5"
    assert all(call.kwargs["check"] for call in run.call_args_list)
    assert all(call.kwargs["stdout"] == cortexcli_utils.subprocess.PIPE for call in run.call_args_list)
    assert all(call.kwargs["stderr"] == cortexcli_utils.subprocess.STDOUT for call in run.call_args_list)
    assert all(call.kwargs["text"] for call in run.call_args_list)
    assert observed_permissions == [(0o700, 0o600), (0o700, 0o600)]
    assert len(observed_sources) == 2
    assert all("https://" in source and "http://" not in source for source in observed_sources)


def test_ensure_hyperscan_skips_when_library_is_present():
    patches = _patch_hyperscan_environment(installed=True)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
        cortexcli_utils.subprocess, "run"
    ) as run:
        ensure_hyperscan()
    run.assert_not_called()


def test_ensure_hyperscan_rejects_unsupported_distribution():
    patches = _patch_hyperscan_environment(release={"ID": "alpine"})
    with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
        cortexcli_utils.subprocess, "run"
    ) as run, pytest.raises(RuntimeError, match="install it manually"):
        ensure_hyperscan()
    run.assert_not_called()
