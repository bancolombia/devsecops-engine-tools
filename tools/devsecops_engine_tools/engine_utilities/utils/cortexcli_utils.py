import hashlib
import io
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

import requests

HYPERSCAN_PACKAGE = "libhyperscan5"
HYPERSCAN_LIBRARY = "libhs.so.5"


def _hyperscan_installed():
    try:
        output = subprocess.run(["ldconfig", "-p"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return False
    return HYPERSCAN_LIBRARY in output


def _os_release():
    with open("/etc/os-release", encoding="utf-8") as release_file:
        return {
            key: value.strip().strip('"')
            for key, _, value in (line.partition("=") for line in release_file)
            if key and value
        }


def ensure_hyperscan():
    """Install libhyperscan5, required by the Cortex CWP scanner, when it is missing on Ubuntu."""
    if platform.system().lower() != "linux" or _hyperscan_installed():
        return
    privilege = [] if os.geteuid() == 0 else ["sudo", "-n"]
    if privilege and shutil.which("sudo") is None:
        raise RuntimeError(f"{HYPERSCAN_PACKAGE} is required and cannot be installed without root or sudo")
    release = _os_release()
    if release.get("ID") != "ubuntu" or "VERSION_CODENAME" not in release or shutil.which("apt-get") is None:
        raise RuntimeError(f"{HYPERSCAN_PACKAGE} is required; install it manually on this system")
    codename = release["VERSION_CODENAME"]
    keyring = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
    # Isolated official sources: broken third-party repositories must not block the install.
    sources = "".join(
        f"deb [signed-by={keyring}] {url} {suite} main universe\n"
        for url, suite in (
            ("https://archive.ubuntu.com/ubuntu", codename),
            ("https://archive.ubuntu.com/ubuntu", f"{codename}-updates"),
            ("https://security.ubuntu.com/ubuntu", f"{codename}-security"),
        )
    )
    with tempfile.TemporaryDirectory() as directory:
        lists_directory = os.path.join(directory, "lists")
        os.makedirs(os.path.join(lists_directory, "partial"))
        descriptor, sources_file = tempfile.mkstemp(prefix="ubuntu-", suffix=".list", dir=directory)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(sources)
        options = [
            "-o", f"Dir::Etc::sourcelist={sources_file}",
            "-o", "Dir::Etc::sourceparts=-",
            "-o", f"Dir::State::lists={lists_directory}",
            "-o", "APT::Update::Error-Mode=any",
        ]
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        subprocess.run(
            privilege + ["apt-get", *options, "update"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        subprocess.run(
            privilege + ["apt-get", *options, "install", "-y", "--no-install-recommends", HYPERSCAN_PACKAGE],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        subprocess.run(
            privilege + ["ldconfig"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )


def download_cortexcli(version):
    version = version.removeprefix("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("CORTEX_CLI_VERSION must be a release version such as 0.37.0")
    system = platform.system().lower()
    architecture = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower()
    )
    if system not in ("linux", "darwin", "windows") or architecture is None or (
        system == "windows" and architecture != "amd64"
    ):
        raise ValueError("Unsupported platform for cortexcli")
    binary_name = "cortexcli.exe" if system == "windows" else "cortexcli"
    directory = os.path.join(os.getcwd(), ".cortexcli", version, f"{system}-{architecture}")
    binary_path = os.path.join(directory, binary_name)
    if os.path.isfile(binary_path):
        return binary_path

    extension = "zip" if system == "windows" else "tar.gz"
    release_url = f"https://github.com/PaloAltoNetworks/homebrew-cortexcli/releases/download/v{version}"
    checksums = requests.get(f"{release_url}/SHA256SUMS", timeout=60)
    checksums.raise_for_status()
    # 0.37.0 publishes "cortexcli-v0.37.0-..."; 0.111.0 publishes "cortexcli-0.111.0-...".
    published = {
        parts[1].lstrip("*"): parts[0]
        for line in checksums.text.splitlines()
        if len(parts := line.split()) == 2
    }
    asset = next(
        (
            name
            for prefix in ("v", "")
            if (name := f"cortexcli-{prefix}{version}-{system}-{architecture}.{extension}") in published
        ),
        None,
    )
    if asset is None:
        raise ValueError("Invalid cortexcli download checksum: asset not found in SHA256SUMS")
    response = requests.get(f"{release_url}/{asset}", timeout=60)
    response.raise_for_status()
    if hashlib.sha256(response.content).hexdigest() != published[asset]:
        raise ValueError("Invalid cortexcli download checksum")

    archive_data = io.BytesIO(response.content)
    if system == "windows":
        with zipfile.ZipFile(archive_data) as archive:
            binary = archive.read(binary_name)
    else:
        with tarfile.open(fileobj=archive_data, mode="r:gz") as archive:
            member = archive.getmember(binary_name)
            if not member.isfile():
                raise ValueError("Invalid cortexcli executable in archive")
            with archive.extractfile(member) as executable:
                binary = executable.read()
    os.makedirs(directory, exist_ok=True)
    with open(binary_path, "wb") as executable:
        executable.write(binary)
    os.chmod(binary_path, 0o700)
    return binary_path