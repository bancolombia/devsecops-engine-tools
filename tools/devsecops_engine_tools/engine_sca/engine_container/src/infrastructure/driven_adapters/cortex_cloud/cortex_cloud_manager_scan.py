import json
import subprocess

from devsecops_engine_tools.engine_sca.engine_container.src.domain.model.gateways.tool_gateway import (
    ToolGateway,
)
from devsecops_engine_tools.engine_sca.engine_container.src.infrastructure.driven_adapters.cortex_cloud.cortex_deserialize_output import (
    CortexDeserealizator,
    normalize_cortex_output,
)
from devsecops_engine_tools.engine_utilities.sbom.deserealizator import (
    get_list_component,
)
from devsecops_engine_tools.engine_utilities import settings
from devsecops_engine_tools.engine_utilities.utils.cortexcli_utils import (
    download_cortexcli,
    ensure_hyperscan,
)
from devsecops_engine_tools.engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_tools.engine_utilities.utils.palo_alto_utils import (
    write_palo_alto_base_image,
)

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()


def extract_scan_json(stdout):
    # Discard CLI notices before the intro as well as the intro itself.
    intro_start = stdout.find("<SCAN_INTRO_START>")
    if intro_start >= 0:
        intro_end = stdout.find("<SCAN_INTRO_END>", intro_start + len("<SCAN_INTRO_START>"))
        if intro_end >= 0:
            stdout = stdout[intro_end + len("<SCAN_INTRO_END>") :]
    return json.loads(stdout.strip())


class CortexCloudManagerScan(ToolGateway):
    def _resolve_credentials(self, secret_tool, token_engine_container):
        if secret_tool:
            api_key = secret_tool.get("token_cortex")
            api_key_id = secret_tool.get("access_cortex")
            if api_key and api_key_id:
                return {"token_cortex": api_key, "access_cortex": api_key_id}

        if token_engine_container:
            try:
                api_key_id, api_key = token_engine_container.split(":", 1)
            except ValueError as error:
                raise ValueError(
                    "Cortex credentials must use API_KEY_ID:API_KEY format"
                ) from error
            if api_key_id and api_key:
                return {"token_cortex": api_key, "access_cortex": api_key_id}

        raise ValueError(
            "Cortex Cloud credentials are missing. Provide them through Secret Manager "
            "or --token_engine_container API_KEY_ID:API_KEY"
        )

    def _build_auth_command(self, file_path, cortex_config, secret_tool):
        command = [file_path]
        api_base_url = cortex_config.get("CORTEX_API_URL")
        if api_base_url:
            command.extend(["--api-base-url", api_base_url])
        command.extend(
            [
                "--api-key",
                secret_tool["token_cortex"],
                "--api-key-id",
                secret_tool["access_cortex"],
            ]
        )
        return command

    def scan_image(
        self,
        file_path,
        image_name,
        result_file,
        remoteconfig,
        secret_tool,
        docker_address,
        is_compressed_file,
    ):
        cortex_config = remoteconfig.get("CORTEX_CLOUD", {})
        command = self._build_auth_command(file_path, cortex_config, secret_tool) + [
            "--soft-fail",
            "image",
            "scan",
            "--output-format",
            "json",
        ]
        if docker_address:
            command.extend(["--docker-host", docker_address])
        if is_compressed_file:
            command.append("--archive")
        command.append(image_name)

        try:
            result = subprocess.run(
                command,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            data = extract_scan_json(result.stdout)
            data["results"] = normalize_cortex_output(data)["results"]
            with open(result_file, "w", encoding="utf-8") as output_file:
                json.dump(data, output_file, indent=2)
            print(f"The image {image_name} was scanned")
            return result_file
        except subprocess.CalledProcessError as error:
            logger.error("Cortex Cloud scan failed with exit code %s", error.returncode)
        except (ValueError, OSError) as error:
            logger.error("Could not save Cortex Cloud scan results: %s", error)
        return None

    def _generate_sbom(
        self,
        file_path,
        image_name,
        remoteconfig,
        secret_tool,
        docker_address,
        is_compressed_file,
    ):
        cortex_config = remoteconfig.get("CORTEX_CLOUD", {})
        sbom_format = cortex_config.get("SBOM_FORMAT", "cyclonedx_json")
        sbom_type = cortex_config.get("SBOM_TYPE", "cyclonedx1.4")
        sbom_file = f"{image_name.replace('/', '_').replace(':', '_')}_SBOM.json"
        command = self._build_auth_command(file_path, cortex_config, secret_tool) + [
            "image",
            "sbom",
            "--output-format",
            "json",
            "--sbom-type",
            sbom_type,
            "--output-file",
            sbom_file,
        ]
        if docker_address:
            command.extend(["--docker-host", docker_address])
        if is_compressed_file:
            command.append("--archive")
        command.append(image_name)

        try:
            subprocess.run(
                command,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            return get_list_component(sbom_file, sbom_format)
        except (subprocess.CalledProcessError, OSError, ValueError) as error:
            logger.error("Cortex Cloud SBOM generation failed: %s", error)
            return None

    def run_tool_container_sca(
        self,
        remoteconfig,
        secret_tool,
        token_engine_container,
        image_name,
        result_file,
        base_image,
        exclusions,
        generate_sbom,
        docker_address,
        is_compressed_file=False,
        cross_approval_exclusions=None,
    ):
        cortex_config = remoteconfig.get("CORTEX_CLOUD", {})
        version = cortex_config.get("CORTEX_CLI_VERSION", "0.37.0")
        secret_tool = self._resolve_credentials(secret_tool, token_engine_container)
        file_path = download_cortexcli(version)
        try:
            ensure_hyperscan()
        except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
            output = getattr(error, "output", None) or getattr(error, "stderr", None)
            logger.warning(
                "Could not install libhyperscan5 automatically: %s%s",
                error,
                f"\n{output}" if output else "",
            )
        image_scanned = self.scan_image(
            file_path,
            image_name,
            result_file,
            remoteconfig,
            secret_tool,
            docker_address,
            is_compressed_file,
        )
        sbom_components = None
        if image_scanned and base_image:
            write_palo_alto_base_image(
                result_file,
                base_image,
                exclusions,
                remoteconfig,
                "CORTEX",
                cross_approval_exclusions,
            )
        if image_scanned and generate_sbom:
            sbom_components = self._generate_sbom(
                file_path,
                image_name,
                remoteconfig,
                secret_tool,
                docker_address,
                is_compressed_file,
            )
        return image_scanned, sbom_components

    def get_container_context_from_results(self, path_file_results):
        return CortexDeserealizator().get_container_context_from_results(path_file_results)