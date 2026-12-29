from devsecops_engine_tools.engine_core.src.infrastructure.entry_points.entry_point_core import (
    init_engine_core,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.defect_dojo.defect_dojo import (
    DefectDojoPlatform,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.aws.secrets_manager import (
    SecretsManager,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.azure.azure_devops import (
    AzureDevops,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.github.github_actions import (
    GithubActions,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.runtime_local.runtime_local import (
    RuntimeLocal,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.aws.s3_manager import (
    S3Manager,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.printer_pretty_table.printer_pretty_table import (
    PrinterPrettyTable,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.syft.syft import (
    Syft
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.cdxgen.cdxgen import (
    CdxGen
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.risk_score.risk_score import (
    RiskScore,
)
from devsecops_engine_tools.engine_core.src.infrastructure.driven_adapters.context_extraction.context_extraction_manager import (
    ContextExtractionManager,
)
import sys
import argparse
import traceback
from devsecops_engine_tools.engine_utilities.dependency_track.infrastructure.driver_adapters.dependency_track import DependencyTrack
from devsecops_engine_tools.engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_tools.engine_utilities import settings
from devsecops_engine_tools.version import version

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()


def parse_separated_list(value, choices):
    values = value.split(",")
    # Validar cada elemento de la lista
    for val in values:
        if val not in choices:
            raise argparse.ArgumentTypeError(
                f"Invalid value: {val}. Valid values are: {', '.join(choices)}"
            )

    return values


def parse_choices(choices):
    def parse_with_choices(value):
        return parse_separated_list(value, choices)

    return parse_with_choices


def get_inputs_from_cli(args):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-v", "--version", action="version", version="{version}".format(version=version)
    )
    parser.add_argument(
        "-pd",
        "--platform_devops",
        choices=["azure", "github", "local"],
        type=str,
        required=True,
        help="Platform where is executed",
    )
    parser.add_argument(
        "-rcs",
        "--remote_config_source",
        choices=["azure", "github", "local"],
        type=str,
        required=True,
        help="Source of the remote config repo",
    )
    parser.add_argument(
        "-rcf",
        "--remote_config_repo",
        type=str,
        required=True,
        help="Name or Folder Path of Remote Config Repo",
    )
    parser.add_argument(
        "-rcb",
        "--remote_config_branch",
        type=str,
        required=False,
        default="",
        help="Name of the branch of Remote Config Repo",
    )
    parser.add_argument(
        "-t",
        "--tool",
        choices=[
            "nuclei",
            "bearer",
            "checkov",
            "kics",
            "kubescape",
            "conftest",
            "trufflehog",
            "gitleaks",
            "prisma",
            "cortex",
            "trivy",
            "xray",
            "dependency_check",
            "kiuwan",
            "cdxgen",
            "all_tools",
        ],
        type=str,
        required=False,
        help="Tool to execute according to the module",
    )
    parser.add_argument(
        "-m",
        "--module",
        choices=[
            "engine_iac",
            "engine_dast",
            "engine_code",
            "engine_secret",
            "engine_dependencies",
            "engine_container",
            "engine_license",
            "engine_risk",
            "engine_function",
        ],
        type=str,
        required=True,
        help="Module to execute",
    )
    parser.add_argument(
        "-fp",
        "--folder_path",
        type=str,
        required=False,
        help="Folder Path to scan, only apply engine_iac, engine_code, engine_secret and engine_dependencies tools",
    )
    parser.add_argument(
        "--generate_sbom_only",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Generate the dependencies SBOM without scanning it. Only applies to engine_dependencies.",
    )
    parser.add_argument(
        "-tr",
        "--terraform_repo_root",
        type=str,
        required=False,
        help="Folder Path containing the terraform code used to generate a given plan file, only apply engine_iac with checkov",
    )
    parser.add_argument(
        "-p",
        "--platform",
        type=parse_choices({"all", "docker", "k8s", "cloudformation", "openapi", "terraform", "serverless", "bicep", "n8n"}),
        required=False,
        default="all",
        help="Platform to scan, applies only to the engine_iac tool and it is possible to select several {all, docker, k8s, cloudformation, openapi, terraform}",
    )
    parser.add_argument(
        "--use_secrets_manager",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Use Secrets Manager to get the tokens",
    )
    parser.add_argument(
        "--use_vulnerability_management",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Use Vulnerability Management to send the vulnerabilities to the platform",
    )
    parser.add_argument(
        "--send_metrics",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Enable or Disable the send metrics to the driven adapter metrics",
    )
    parser.add_argument(
        "--token_cmdb", required=False, help="Token to connect to the CMDB"
    )
    parser.add_argument(
        "--token_vulnerability_management",
        required=False,
        help="Token to connect to the Vulnerability Management",
    )
    parser.add_argument(
        "--token_engine_container",
        required=False,
        help=(
            "Credentials for engine_container: Prisma accesskey:secretkey or "
            "Cortex API_KEY_ID:API_KEY."
        ),
    )
    parser.add_argument(
        "--token_engine_dependencies",
        required=False,
        help="Token to execute engine_dependencies if is necessary. If using xray as engine_dependencies tool, the token is the base64 of artifactory server config that can be obtain from jfrog cli with 'jf config export <ServerID>' command.",
    )
    parser.add_argument(
        "--token_external_checks",
        required=False,
        help="Token for downloading external checks from engine_iac or engine_secret if is necessary. Ej: github_token:token, github_app:private_key, ssh:privatekey:pass",
    )
    parser.add_argument(
        "--token_engine_code",
        type=str,
        required=False,
        help="Password for connecting with the kiuwan platform. In order to get a kiuwan pass, go to the platform and select the pass of the account selected for the engine."
    )
    parser.add_argument(
        "--token_license_analyzer",
        type=str,
        required=False,
        help="Token to execute license analyzer if is necessary. The expected value is the API key to connect with the license analyzer tool, for example, Dependency Track API key.",
    )
    parser.add_argument(
        "--use_license_analyzer",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Enable or disable the license analyzer upload to a third-party tool. Only runs if SBOM_MANAGER is enabled for the current branch.",
    )
    parser.add_argument(
        "--xray_mode",
        choices=["scan", "audit","build-scan"],
        required=False,
        default="scan",
        help="Mode to execute xray, only apply engine_dependencies xray tool",
    )
    parser.add_argument(
        "--image_to_scan",
        required=False,
        help="Name of image to scan for engine_container",
    )
    parser.add_argument(
        "--dast_file_path",
        required=False,
        help="File path containing the configuration, structured according to the documentation, \
        for the API or web application to be scanned by the DAST tool."
    )
    parser.add_argument(
        "-c",
        "--context",
        choices=["true", "false"],
        type=str,
        required=False,
        default="false",
        help="Print the generated context to the execution logs."
    )
    parser.add_argument(
        "--docker_address",
        required=False,
        help="Address of the Docker daemon to connect to."
    )
    parser.add_argument(
        "--excepted_checks",
        type=str,
        required=False,
        default="",
        help="Comma-separated list of check ids already excepted for this execution, they are treated as \
        soft-fail: the findings are reported but do not break the build. Only applies to engine_iac. \
        Ej: CKV_AWS_18,CKV_AWS_21",
    )
    TOOLS = {
        "engine_iac": ["checkov", "kics", "kubescape", "conftest"],
        "engine_secret": ["trufflehog", "gitleaks", "all_tools"],
        "engine_container": ["prisma", "cortex", "trivy"],
        "engine_dependencies": ["xray", "dependency_check", "trivy"],
        "engine_license": ["cdxgen"],
        "engine_code": ["bearer", "kiuwan"],
        "engine_dast": ["nuclei"],
        "engine_risk": None,
        "engine_function": ["prisma"],
    }

    args = parser.parse_args()

    if args.module in TOOLS and args.tool:
        allowed_tools = TOOLS[args.module]
        if allowed_tools is None:
            parser.error(f"The tool flag should not be used with module {args.module}")
        elif allowed_tools and (args.tool not in allowed_tools):
            parser.error(f"Invalid value for tool. Allowed values for the provided module {args.module} are: {', '.join(allowed_tools)}")

    return {
        "platform_devops": args.platform_devops,
        "remote_config_repo": args.remote_config_repo,
        "remote_config_branch": args.remote_config_branch,
        "remote_config_source": args.remote_config_source,
        "tool": args.tool,
        "module": args.module,
        "folder_path": args.folder_path,
        "generate_sbom_only": args.generate_sbom_only,
        "terraform_repo_root": args.terraform_repo_root,
        "platform": args.platform,
        "use_secrets_manager": args.use_secrets_manager,
        "use_vulnerability_management": args.use_vulnerability_management,
        "send_metrics": args.send_metrics,
        "token_cmdb": args.token_cmdb,
        "token_vulnerability_management": args.token_vulnerability_management,
        "token_engine_container": args.token_engine_container,
        "token_engine_dependencies": args.token_engine_dependencies,
        "token_external_checks": args.token_external_checks,
        "token_engine_code": args.token_engine_code,
        "token_license_analyzer": args.token_license_analyzer,
        "use_license_analyzer": args.use_license_analyzer,
        "xray_mode": args.xray_mode,
        "image_to_scan": args.image_to_scan,
        "dast_file_path": args.dast_file_path,
        "context": args.context,
        "docker_address": args.docker_address,
        "excepted_checks": args.excepted_checks,
    }


def application_core() -> int:
    tb = True
    devops_platform_gateway = None
    try:
        # Get inputs from CLI
        args = get_inputs_from_cli(sys.argv[1:])

        # Define driven adapters for gateways
        vulnerability_management_gateway = DefectDojoPlatform()
        secrets_manager_gateway = SecretsManager()
        devops_platform_gateway = {
            "azure": AzureDevops(),
            "github": GithubActions(),
            "local": RuntimeLocal(),
        }.get(args["platform_devops"])
        remote_config_source_gateway = {
            "azure": AzureDevops(),
            "github": GithubActions(),
            "local": RuntimeLocal(),
        }.get(args["remote_config_source"])
        metrics_manager_gateway = S3Manager()
        printer_table_gateway = PrinterPrettyTable()
        sbom_tool_gateway = {
            "syft": Syft(),
            "cdxgen": CdxGen()
        }
        risk_score_gateway = RiskScore()
        context_extraction_gateway = ContextExtractionManager(risk_score_gateway)
        license_tool_gateway = {
            "dependency_track": DependencyTrack()
        }

        # Activate traceback
        config_tool = remote_config_source_gateway.get_remote_config(
            args["remote_config_repo"], "/engine_core/ConfigTool.json", args["remote_config_branch"]
        )
        tb = config_tool.get("TRACEBACK", False)

        init_engine_core(
            vulnerability_management_gateway,
            secrets_manager_gateway,
            devops_platform_gateway,
            remote_config_source_gateway,
            printer_table_gateway,
            metrics_manager_gateway,
            sbom_tool_gateway,
            risk_score_gateway,
            context_extraction_gateway,
            license_tool_gateway,
            args
        )
        return devops_platform_gateway.exit_code

    except Exception as e:
        error_msg = ""
        if tb: error_msg = " | " + traceback.format_exc().replace("\n", " | ")

        logger.error("Error engine_core: {0} ".format(str(e)))
        if devops_platform_gateway is not None:
            print(
                devops_platform_gateway.message(
                    "error", "Error engine_core: {0}{1}".format(str(e), error_msg)
                )
            )
            print(devops_platform_gateway.result_pipeline("failed"))
        return 1


if __name__ == "__main__":
    sys.exit(application_core())