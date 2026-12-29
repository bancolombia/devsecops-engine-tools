from dataclasses import dataclass, field
from typing import Dict
import re
import os
from devsecops_engine_tools.engine_core.src.domain.model.gateway.vulnerability_management_gateway import (
    VulnerabilityManagementGateway,
)
from devsecops_engine_tools.engine_core.src.domain.model.vulnerability_management import (
    VulnerabilityManagement,
)
from devsecops_engine_tools.engine_utilities.defect_dojo import (
    DefectDojo,
    ImportScanRequest,
    Connect,
    Finding,
    Engagement,
    Product,
    Component,
    FindingExclusion,
    LongRiskAcceptance,
)
from devsecops_engine_tools.engine_core.src.domain.model.exclusions import Exclusions
from devsecops_engine_tools.engine_core.src.domain.model.report import Report
from devsecops_engine_tools.engine_utilities.utils.session_manager import SessionManager
from devsecops_engine_tools.engine_utilities.utils.utils import Utils
from devsecops_engine_tools.engine_core.src.domain.model.customs_exceptions import (
    ExceptionVulnerabilityManagement,
    ExceptionFindingsExcepted,
    ExceptionGettingFindings,
    ExceptionGettingEngagements,
)
from devsecops_engine_tools.engine_core.src.infrastructure.helpers.util import (
    format_date,
)
from functools import partial
from devsecops_engine_tools.engine_utilities.utils.logger_info import MyLogger
from devsecops_engine_tools.engine_utilities import settings
from devsecops_engine_tools.engine_utilities.defect_dojo.domain.serializers.import_scan import (
    ImportScanSerializer,
)
import concurrent.futures

logger = MyLogger.__call__(**settings.SETTING_LOGGER).get_logger()

@dataclass
class DefectDojoPlatform(VulnerabilityManagementGateway):

    RISK_ACCEPTED = "Risk Accepted"
    OUT_OF_SCOPE = "Out of Scope"
    FALSE_POSITIVE = "False Positive"
    TRANSFERRED_FINDING = "Transferred Finding"
    ON_WHITELIST = "On Whitelist"
    LONG_TERM_RISK_ACCEPTANCE_TAG = "long_term_risk_acceptance"

    enviroment_mapping: Dict[str, str] = field(default_factory=lambda: {
        "dev": "Development",
        "qa": "Staging",
        "pdn": "Production",
        "default": "Production",
    })

    scan_type_mapping: Dict[str, str] = field(default_factory=lambda: {
        "CHECKOV": "Checkov Scan",
        "CONFTEST": "Conftest Scan",
        "PRISMA": "Twistlock Image Scan",
        "CORTEX": "Twistlock Image Scan",
        "XRAY": "JFrog Xray On Demand Binary Scan",
        "TRUFFLEHOG": "Trufflehog Scan",
        "TRIVY": "Trivy Scan",
        "KUBESCAPE": "Kubescape JSON Importer",
        "KICS": "KICS Scan",
        "BEARER": "Bearer CLI",
        "DEPENDENCY_CHECK": "Dependency Check Scan",
        "SONARQUBE": "SonarQube API Import",
        "GITLEAKS": "Gitleaks Scan",
        "NUCLEI": "Nuclei Scan",
        "KIUWAN": "Kiuwan Scan"
    })
    
    multiple_scan_types: Dict[str, Dict[str, Dict[str, object]]] = field(default_factory=lambda: {
        "engine_secret": {
            "ALL_TOOLS": {
                "scanners": ["GITLEAKS", "TRUFFLEHOG"],
                "file_separator": "#"
            }
        }
    })

    # memoizes the long-term risk acceptance object per service to avoid duplicate API calls
    _long_risk_acceptance_cache: Dict[str, object] = field(
        default_factory=dict, init=False, repr=False
    )

    def send_vulnerability_management(
        self, vulnerability_management: VulnerabilityManagement
    ):
        try:
            use_cmdb = vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["CMDB"].get("USE_CMDB", False)

            token_dd = self._resolve_token(
                vulnerability_management.dict_args["token_vulnerability_management"],
                vulnerability_management.secret_tool,
                "token_defect_dojo",
            )
            token_cmdb = (
                self._resolve_token(
                    vulnerability_management.dict_args["token_cmdb"],
                    vulnerability_management.secret_tool,
                    "token_cmdb",
                )
                if use_cmdb
                else None
            )

            if not self._should_send_to_vulnerability_management(vulnerability_management):
                return

            tags = self._build_vulnerability_management_tags(vulnerability_management)
            self._dispatch_vulnerability_management_report(
                vulnerability_management, token_cmdb, token_dd, tags, use_cmdb
            )

        except Exception as ex:
            raise ExceptionVulnerabilityManagement(
                f"Error sending report to vulnerability management with the following error: {str(ex)}"
            )

    def _resolve_token(self, dict_arg_token, secret_tool, secret_key):
        # secret_tool may be None; only subscript it when dict_arg_token is missing
        return dict_arg_token if dict_arg_token is not None else secret_tool[secret_key]

    def _should_send_to_vulnerability_management(self, vulnerability_management):
        return any(
            branch in str(vulnerability_management.branch_tag)
            for branch in vulnerability_management.config_tool[
                "VULNERABILITY_MANAGER"
            ]["BRANCH_FILTER"]
        ) or (vulnerability_management.dict_args["module"] == "engine_secret")

    def _build_vulnerability_management_tags(self, vulnerability_management):
        module = vulnerability_management.dict_args["module"]
        tags = [module]

        if module == "engine_iac":
            tags = [
                f"{module}_{'_'.join(vulnerability_management.dict_args['platform'])}"
            ]
            if vulnerability_management.input_core.scope_service != vulnerability_management.input_core.scope_pipeline:
                tags.append(
                    vulnerability_management.input_core.scope_service.replace(
                        f"{vulnerability_management.input_core.scope_pipeline}_", ""
                    )
                )

        if module == "engine_container" and self._has_multiple_scanned_images():
            match = re.search(
                r"(?<=:)([^-]+)",
                vulnerability_management.dict_args["image_to_scan"],
            )
            tags.append(match.group(1) if match else None)

        if module == "engine_dast":
            dast_file_path = vulnerability_management.dict_args["dast_file_path"]
            tag_suffix = os.path.splitext(os.path.basename(dast_file_path))[0].replace('-', '_')
            tags = [f"{module}_{tag_suffix}"]

        return tags

    def _has_multiple_scanned_images(self):
        return (
            sum(
                1
                for line in open("scanned_images.txt", "r", encoding="utf-8")
                if line.strip()
            )
            > 1
        )

    def _dispatch_vulnerability_management_report(
        self, vulnerability_management, token_cmdb, token_dd, tags, use_cmdb
    ):
        module = vulnerability_management.dict_args["module"]
        scan_type = vulnerability_management.scan_type
        module_scan_types = self.multiple_scan_types.get(module, {})

        if scan_type in module_scan_types:
            files = vulnerability_management.input_core.path_file_results.split(
                module_scan_types[scan_type]["file_separator"]
            )
            all_tools = module_scan_types[scan_type]["scanners"]
            print_url = True
            for index, file in enumerate(files):
                vulnerability_management.input_core.path_file_results = file
                vulnerability_management.scan_type = all_tools[index]
                self._send_report_to_vulnerability_management(
                    vulnerability_management,
                    token_cmdb,
                    token_dd,
                    tags,
                    use_cmdb,
                    print_url
                )
                print_url = False
        else:
            self._send_report_to_vulnerability_management(
                vulnerability_management,
                token_cmdb,
                token_dd,
                tags,
                use_cmdb,
            )
    
    def _send_report_to_vulnerability_management(
        self, 
        vulnerability_management, 
        token_cmdb, 
        token_dd, 
        tags, 
        use_cmdb,
        print_url=True
    ):
        request = self._build_request_importscan(
            vulnerability_management,
            token_cmdb,
            token_dd,
            tags,
            use_cmdb,
        )

        def request_func():
            return DefectDojo.send_import_scan(request)

        response = Utils().retries_requests(
            request_func,
            vulnerability_management.config_tool["VULNERABILITY_MANAGER"][
                "DEFECT_DOJO"
            ]["MAX_RETRIES_QUERY"],
            retry_delay=5,
        )

        if hasattr(response, "url"):
            if vulnerability_management.config_tool.get("VULNERABILITY_MANAGER").get("DEFECT_DOJO").get("PRINT_DOMAIN"):
                response.url = response.url.replace(
                    vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["HOST_DEFECT_DOJO"],
                    vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["PRINT_DOMAIN"]
                )
            if print_url:
                url_parts = response.url.split("//")
                test_string = "//".join([url_parts[0] + "/", url_parts[1]])
                if "test/" in test_string:
                    print(
                        "Report sent to vulnerability management: ",
                        f"{test_string}/test_details" if vulnerability_management.config_tool['VULNERABILITY_MANAGER']['DEFECT_DOJO']['REDIRECT_NEW_VIEWS'] else test_string,
                    )
        else:
            raise ExceptionVulnerabilityManagement(response)

    def get_product_type_pipeline(self, service, dict_args, secret_tool, config_tool):
        try:
            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )

            dd_max_retries = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "MAX_RETRIES_QUERY"
            ]

            def request_func():
                response = Product.get_product(
                    session=session_manager,
                    request={
                        "name": Connect.get_code_app(
                            service,
                            config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["REGEX_EXPRESSION_CODE_APP"]
                        ),
                        "o": "created",
                        "prefetch": "prod_type",
                    },
                )
                return (
                    response.prefetch.prod_type[str(response.results[0].prod_type)]
                    if response.prefetch
                    else None
                )

            return Utils().retries_requests(request_func, dd_max_retries, retry_delay=5)

        except Exception as ex:
            raise ExceptionVulnerabilityManagement(
                f"Error getting product type with the following error: {str(ex)}"
            )

    def get_findings_excepted(self, service, dict_args, secret_tool, config_tool):
        logger.info("Starting get_findings_excepted")
        try:
            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )

            dd_limits_query = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "LIMITS_QUERY"
            ]
            dd_max_retries = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "MAX_RETRIES_QUERY"
            ]
            tool = dict_args["module"]

            risk_accepted_query_params = {
                "risk_accepted": True,
                "is_mitigated": False,
                "tags": tool,
                "limit": dd_limits_query,
                "fields": "id,vuln_id_from_tool,vulnerability_ids,severity,priority_classification,last_status_update,accepted_risks,component_name,component_version,endpoints,tags,file_path"
            }
            out_of_scope_query_params = {
                "out_of_scope": True,
                "tags": tool,
                "limit": dd_limits_query,
                "fields": "id,vuln_id_from_tool,vulnerability_ids,severity,priority_classification,last_status_update,component_name,component_version,endpoints,tags,file_path"
            }
            false_positive_query_params = {
                "false_p": True,
                "tags": tool,
                "limit": dd_limits_query,
                "fields": "id,vuln_id_from_tool,vulnerability_ids,severity,priority_classification,last_status_update,component_name,component_version,endpoints,tags,file_path"
            }
            transfer_finding_query_params = {
                "risk_status": "Transfer Accepted",
                "is_mitigated": False,
                "tags": tool,
                "limit": dd_limits_query,
                "fields": "id,vuln_id_from_tool,vulnerability_ids,severity,priority_classification,transfer_finding,endpoints,component_name,component_version,tags,file_path"
            }
            white_list_query_params = {
                "risk_status": self.ON_WHITELIST,
                "is_mitigated": False,
                "tags": tool,
                "limit": dd_limits_query,
                "fields": "id,vuln_id_from_tool,vulnerability_ids,severity,priority_classification,endpoints,component_name,component_version,tags,file_path"
            }

            long_term_risk_acceptance_lookup = partial(
                self._get_long_risk_acceptance,
                service,
                dict_args,
                secret_tool,
                config_tool,
            )

            exclusions_risk_accepted = self._get_findings_with_exclusions(
                session_manager,
                service,
                dd_max_retries,
                risk_accepted_query_params,
                tool,
                self._format_date_to_dd_format,
                self.RISK_ACCEPTED,
                long_term_risk_acceptance_lookup=long_term_risk_acceptance_lookup,
            )

            exclusions_false_positive = self._get_findings_with_exclusions(
                session_manager,
                service,
                dd_max_retries,
                false_positive_query_params,
                tool,
                self._format_date_to_dd_format,
                self.FALSE_POSITIVE,
            )

            exclusions_out_of_scope = self._get_findings_with_exclusions(
                session_manager,
                service,
                dd_max_retries,
                out_of_scope_query_params,
                tool,
                self._format_date_to_dd_format,
                self.OUT_OF_SCOPE,
            )

            exclusions_transfer_finding = self._get_findings_with_exclusions(
                session_manager,
                service,
                dd_max_retries,
                transfer_finding_query_params,
                tool,
                self._format_date_to_dd_format,
                self.TRANSFERRED_FINDING,
            )

            white_list = self._get_finding_exclusion(
                session_manager,
                dd_max_retries,
                {
                    "type": "white_list",
                    "status": "Accepted",
                    "limit": dd_limits_query
                },
            )

            exclusions_white_list = self._get_findings_with_exclusions(
                session_manager,
                service,
                dd_max_retries,
                white_list_query_params,
                tool,
                self._format_date_to_dd_format,
                self.ON_WHITELIST,
                white_list=white_list,
            )

            return (
                list(exclusions_risk_accepted)
                + list(exclusions_false_positive)
                + list(exclusions_out_of_scope)
                + list(exclusions_transfer_finding)
                + list(exclusions_white_list)
            )

        except Exception as ex:
            raise ExceptionFindingsExcepted(
                f"Error getting excepted findings with the following error: {str(ex)}"
            )

    def get_all(self, service, dict_args, secret_tool, config_tool):
        try:
            all_findings_query_params = {
                "limit": config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                    "LIMITS_QUERY"
                ],
                "duplicate": "false",
                "fields": "id,vulnerability_ids,vuln_id_from_tool,component_name,component_version,endpoints,file_path,tags,severity,age,active,risk_status,created,publish_date,last_status_update,accepted_risks,transfer_finding,epss_score,is_mitigated,description,risk_accepted,false_p,out_of_scope,service,unique_id_from_tool,priority,priority_classification",
            }
            max_retries = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "MAX_RETRIES_QUERY"
            ]
            host_dd = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "HOST_DEFECT_DOJO"
            ]

            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )

            findings = self._get_findings(
                session_manager,
                service,
                max_retries,
                all_findings_query_params,
            )

            all_findings = list(
                map(
                    partial(self._create_report, host_dd=host_dd),
                    findings,
                )
            )

            white_list = self._get_finding_exclusion(
                session_manager,
                max_retries,
                {
                    "type": "white_list",
                    "status": "Accepted",
                },
            )

            long_term_risk_acceptance_lookup = partial(
                self._get_long_risk_acceptance,
                service,
                dict_args,
                secret_tool,
                config_tool,
            )

            all_exclusions = self._get_report_exclusions(
                all_findings,
                self._format_date_to_dd_format,
                host_dd=host_dd,
                white_list=white_list,
                long_term_risk_acceptance_lookup=long_term_risk_acceptance_lookup,
            )

            return all_findings, all_exclusions

        except Exception as ex:
            raise ExceptionGettingFindings(ex)

    def get_active_engagements(
        self, engagement_name, dict_args, secret_tool, config_tool
    ):
        try:
            request_is = ImportScanRequest(
                token_defect_dojo=dict_args.get("token_vulnerability_management")
                or secret_tool.get("token_defect_dojo"),
                host_defect_dojo=config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                    "HOST_DEFECT_DOJO"
                ],
                engagement_name=engagement_name,
            )

            request_active = {
                "name": engagement_name,
                "limit": config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                    "LIMITS_QUERY"
                ],
                "active": "true",
            }

            engagements = Engagement.get_engagements(request_is, request_active).results

            print_domain = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "PRINT_DOMAIN"
            ]
            host_dd = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "HOST_DEFECT_DOJO"
            ]

            if print_domain:
                host_dd = print_domain

            for engagement in engagements:
                engagement.vm_url = f"{host_dd}/engagement/{engagement.id}"

            return engagements

        except Exception as ex:
            raise ExceptionGettingEngagements(
                f"Error getting engagements with the following error: {str(ex)}"
            )

    def send_sbom_components(
        self, sbom_components, service, dict_args, secret_tool, config_tool
    ):
        try:
            engagements = self.get_active_engagements(
                service, dict_args, secret_tool, config_tool
            )
            engagement = [
                engagement for engagement in engagements if engagement.name == service
            ]
            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )

            with concurrent.futures.ThreadPoolExecutor(max_workers=25) as executor:
                futures = [
                    executor.submit(
                        self._process_component,
                        sbom_component,
                        session_manager,
                        engagement,
                    )
                    for sbom_component in sbom_components
                ]
                concurrent.futures.wait(futures)

        except Exception as ex:
            raise ExceptionVulnerabilityManagement(
                f"Error sending components sbom to vulnerability management with the following error: {str(ex)}"
            )

    def get_black_list(self, dict_args, secret_tool, config_tool):
        try:
            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )

            exclusions_black_list = self._get_finding_exclusion(
                session_manager,
                config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                    "MAX_RETRIES_QUERY"
                ],
                {
                    "type": "black_list",
                    "status": "Accepted"
                },
            )

            return [entry.unique_id_from_tool for entry in exclusions_black_list]

        except Exception as ex:
            raise ExceptionVulnerabilityManagement(
                f"Error getting black list with the following error: {str(ex)}"
            )

    def _build_request_importscan(
        self,
        vulnerability_management: VulnerabilityManagement,
        token_cmdb,
        token_dd,
        tags,
        use_cmdb: bool,
    ):
        tool_scm_conf_mapping = vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["TOOL_SCM_MAPPING"]
        tool_sonar_conf_mapping = vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["TOOL_SONAR_MAPPING"]

        common_fields = {
            "scan_type": self.scan_type_mapping[vulnerability_management.scan_type],
            "file": vulnerability_management.input_core.path_file_results,
            "engagement_name": vulnerability_management.input_core.scope_pipeline,
            "source_code_management_uri": vulnerability_management.source_code_management_uri,
            "tool_scm_configuration": (
                tool_scm_conf_mapping[
                    vulnerability_management.repository_provider.upper()
                ]
                if vulnerability_management.repository_provider is not None
                and vulnerability_management.repository_provider.upper()
                in tool_scm_conf_mapping
                else tool_scm_conf_mapping["DEFAULT"]
            ),
            "sla_configuration": vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["TOOL_SLA_MAPPING"],
            "tags": tags,
            "version": vulnerability_management.version,
            "build_id": vulnerability_management.build_id,
            "branch_tag": vulnerability_management.branch_tag,
            "commit_hash": vulnerability_management.commit_hash,
            "service": vulnerability_management.input_core.scope_service,
            "test_title": "_".join(tags),
            "environment": (
                self.enviroment_mapping[vulnerability_management.environment.lower()]
                if vulnerability_management.environment is not None
                and vulnerability_management.environment.lower()
                in self.enviroment_mapping
                else self.enviroment_mapping["default"]
            ),
            "token_defect_dojo": token_dd,
            "host_defect_dojo": vulnerability_management.config_tool[
                "VULNERABILITY_MANAGER"
            ]["DEFECT_DOJO"]["HOST_DEFECT_DOJO"],
            "expression": vulnerability_management.config_tool["VULNERABILITY_MANAGER"][
                "DEFECT_DOJO"]["REGEX_EXPRESSION_CODE_APP"],
            "reimport_scan": vulnerability_management.config_tool[
                "VULNERABILITY_MANAGER"
            ]["DEFECT_DOJO"]["REIMPORT_SCAN"],
            "get_exact_product": vulnerability_management.config_tool[
                "VULNERABILITY_MANAGER"
            ]["DEFECT_DOJO"].get("GET_EXACT_PRODUCT", False),
            "apply_tags_to_findings": vulnerability_management.config_tool[
                "VULNERABILITY_MANAGER"
            ]["DEFECT_DOJO"].get("APPLY_TAGS_TO_FINDINGS", False),
            "tool_sonarqube_configuration": (
                tool_sonar_conf_mapping[
                    vulnerability_management.sonar_instance.upper()
                ]
                if vulnerability_management.sonar_instance is not None
                and vulnerability_management.sonar_instance.upper()
                in tool_sonar_conf_mapping
                else tool_sonar_conf_mapping["DEFAULT"]
            ),
        }

        if use_cmdb:
            cmdb_config = vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["CMDB"]
            cmdb_mapping = cmdb_config["CMDB_MAPPING"]
            
            if variable_code_app := cmdb_config.get("VARIABLE_CODE_APP"):
                common_fields["variable_code_app"] = variable_code_app
            
            request = Connect.cmdb(
                generate_auth_cmdb=vulnerability_management.config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["CMDB"]["GENERATE_AUTH_CMDB"],
                auth_cmdb_request_response=vulnerability_management.config_tool[
                    "VULNERABILITY_MANAGER"
                ]["DEFECT_DOJO"]["CMDB"]["AUTH_CMDB_REQUEST_REPONSE"],
                cmdb_mapping={
                    "product_type_name": cmdb_mapping["PRODUCT_TYPE_NAME"],
                    "product_name": cmdb_mapping["PRODUCT_NAME"],
                    "tag_product": cmdb_mapping["TAG_PRODUCT"],
                    "product_description": cmdb_mapping["PRODUCT_DESCRIPTION"],
                    "codigo_app": cmdb_mapping["CODIGO_APP"],
                },
                token_cmdb=token_cmdb,
                host_cmdb=vulnerability_management.config_tool["VULNERABILITY_MANAGER"][
                    "DEFECT_DOJO"
                ]["CMDB"]["HOST_CMDB"],
                cmdb_request_response=vulnerability_management.config_tool[
                    "VULNERABILITY_MANAGER"
                ]["DEFECT_DOJO"]["CMDB"]["CMDB_REQUEST_RESPONSE"],
                remote_config_source=vulnerability_management.dict_args.get("remote_config_source"),
                remote_config_repo=vulnerability_management.dict_args.get("remote_config_repo"),
                remote_config_path=vulnerability_management.config_tool["VULNERABILITY_MANAGER"][
                    "DEFECT_DOJO"
                ]["CMDB"]["CMDB_MAPPING_PATH"],
                remote_config_branch=vulnerability_management.dict_args.get("remote_config_branch"),
                **common_fields,
            )
        else:
            request = ImportScanSerializer().load(
                {
                    "product_type_name": vulnerability_management.vm_product_type_name,
                    "product_name": vulnerability_management.vm_product_name,
                    "product_description": vulnerability_management.vm_product_description,
                    "code_app": Connect.get_code_app(
                        vulnerability_management.vm_product_name,
                        vulnerability_management.config_tool["VULNERABILITY_MANAGER"][
                            "DEFECT_DOJO"]["REGEX_EXPRESSION_CODE_APP"],
                    ),
                    **common_fields,
                }
            )

        return request

    def _process_component(self, component_sbom, session_manager, engagement):
        request = {
            "name": component_sbom.name,
            "version": component_sbom.version,
            "engagement_id": engagement[0].id,
        }
        components = Component.get_component(session=session_manager, request=request)
        if components.results == []:
            response = Component.create_component(
                session=session_manager, request=request
            )
            logger.debug(
                f"Component created: {response.name} - {response.version} found with id: {response.id}"
            )

    def _get_session_manager(self, dict_args, secret_tool, config_tool):
        token_dd = dict_args.get("token_vulnerability_management") or secret_tool.get(
            "token_defect_dojo"
        )
        session_manager = SessionManager(
            token_dd,
            config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"]["HOST_DEFECT_DOJO"],
        )
        return session_manager

    def _get_long_risk_acceptance(self, service, dict_args, secret_tool, config_tool):
        if service in self._long_risk_acceptance_cache:
            return self._long_risk_acceptance_cache[service]

        long_risk_acceptance = None
        engagements = self.get_active_engagements(
            service, dict_args, secret_tool, config_tool
        )
        engagement = next((e for e in engagements if e.name == service), None)

        if engagement and engagement.long_risk_acceptances:
            session_manager = self._get_session_manager(
                dict_args, secret_tool, config_tool
            )
            max_retries = config_tool["VULNERABILITY_MANAGER"]["DEFECT_DOJO"][
                "MAX_RETRIES_QUERY"
            ]

            def request_func():
                return LongRiskAcceptance.get_long_risk_acceptance(
                    session=session_manager,
                    long_risk_acceptance_id=engagement.long_risk_acceptances,
                )

            long_risk_acceptance = Utils().retries_requests(
                request_func, max_retries, retry_delay=5
            )

        self._long_risk_acceptance_cache[service] = long_risk_acceptance
        return long_risk_acceptance

    def _get_report_exclusions(self, total_findings, date_fn, host_dd, **kwargs):
        exclusions = []
        for finding in total_findings:
            if finding.risk_accepted and not finding.mitigated:
                exclusions.append(
                    self._create_report_exclusion(
                        finding,
                        date_fn,
                        "engine_risk",
                        self.RISK_ACCEPTED,
                        host_dd,
                        **kwargs,
                    )
                )
            elif finding.false_p:
                exclusions.append(
                    self._create_report_exclusion(
                        finding,
                        date_fn,
                        "engine_risk",
                        self.FALSE_POSITIVE,
                        host_dd,
                        **kwargs,
                    )
                )
            elif finding.out_of_scope:
                exclusions.append(
                    self._create_report_exclusion(
                        finding,
                        date_fn,
                        "engine_risk",
                        self.OUT_OF_SCOPE,
                        host_dd,
                        **kwargs,
                    )
                )
            elif finding.risk_status == "Transfer Accepted" and not finding.mitigated:
                exclusions.append(
                    self._create_report_exclusion(
                        finding,
                        date_fn,
                        "engine_risk",
                        self.TRANSFERRED_FINDING,
                        host_dd,
                        **kwargs,
                    )
                )
            elif finding.risk_status == self.ON_WHITELIST and not finding.mitigated:
                exclusions.append(
                    self._create_report_exclusion(
                        finding,
                        date_fn,
                        "engine_risk",
                        self.ON_WHITELIST,
                        host_dd,
                        **kwargs,
                    )
                )
        return exclusions

    def _get_findings_with_exclusions(
        self,
        session_manager,
        service,
        max_retries,
        query_params,
        tool,
        date_fn,
        reason,
        **kwargs,
    ):
        findings = self._get_findings(
            session_manager, service, max_retries, query_params
        )

        return map(
            partial(
                self._create_exclusion,
                date_fn=date_fn,
                tool=tool,
                reason=reason,
                **kwargs,
            ),
            findings,
        )

    def _get_findings(self, session_manager, service, max_retries, query_params):
        def request_func():
            return Finding.get_finding(
                session=session_manager, service=service, **query_params
            ).results

        return Utils().retries_requests(request_func, max_retries, retry_delay=5)

    def _get_finding_exclusion(self, session_manager, max_retries, query_params):
        def request_func():
            return FindingExclusion.get_finding_exclusion(
                session=session_manager, **query_params
            ).results

        return Utils().retries_requests(request_func, max_retries, retry_delay=5)

    def _long_term_risk_acceptance_for_finding(self, finding, long_term_risk_acceptance_lookup):
        if long_term_risk_acceptance_lookup and self.LONG_TERM_RISK_ACCEPTANCE_TAG in (
            finding.tags or []
        ):
            return long_term_risk_acceptance_lookup()
        return None

    def _risk_accepted_expiration_date(self, finding, date_fn, long_term_risk_acceptance_lookup):
        long_risk_acceptance = self._long_term_risk_acceptance_for_finding(
            finding, long_term_risk_acceptance_lookup
        )
        if long_risk_acceptance:
            return date_fn(long_risk_acceptance.expiration_date)
        return date_fn(finding.accepted_risks[-1]["expiration_date"])

    def _risk_accepted_created_date(self, finding, date_fn, long_term_risk_acceptance_lookup):
        long_risk_acceptance = self._long_term_risk_acceptance_for_finding(
            finding, long_term_risk_acceptance_lookup
        )
        if long_risk_acceptance:
            return date_fn(long_risk_acceptance.created)
        return date_fn(finding.accepted_risks[-1]["created"])

    def _date_reason_based(self, finding, date_fn, reason, tool, **kwargs):
        def get_vuln_id(finding, tool):
            if tool == "engine_risk":
                return (
                    finding.id[0]["vulnerability_id"]
                    if finding.id
                    else finding.vuln_id_from_tool
                )
            else:
                return (
                    finding.vulnerability_ids[0]["vulnerability_id"]
                    if finding.vulnerability_ids
                    else finding.vuln_id_from_tool
                )

        def get_dates_from_whitelist(vuln_id, white_list):
            matching_finding = next(
                filter(lambda x: x.unique_id_from_tool == vuln_id or vuln_id in x.unique_id_from_tool, white_list), None
            )
            if matching_finding:
                return date_fn(matching_finding.create_date), date_fn(matching_finding.expiration_date)
            return date_fn(None), date_fn(None)

        try:
            reason_to_dates = {
                self.FALSE_POSITIVE: lambda: (
                    date_fn(finding.last_status_update),
                    date_fn(None),
                ),
                self.OUT_OF_SCOPE: lambda: (
                    date_fn(finding.last_status_update),
                    date_fn(None),
                ),
                self.TRANSFERRED_FINDING: lambda: (
                    date_fn(finding.transfer_finding.date),
                    date_fn(finding.transfer_finding.expiration_date),
                ),
                self.RISK_ACCEPTED: lambda: (
                    self._risk_accepted_created_date(
                        finding, date_fn, kwargs.get("long_term_risk_acceptance_lookup")
                    ),
                    self._risk_accepted_expiration_date(
                        finding, date_fn, kwargs.get("long_term_risk_acceptance_lookup")
                    ),
                ),
                self.ON_WHITELIST: lambda: get_dates_from_whitelist(
                    get_vuln_id(finding, tool), kwargs.get("white_list", [])
                ),
            }

            create_date, expired_date = reason_to_dates.get(
                reason, lambda: (date_fn(None), date_fn(None))
            )()
            return create_date, expired_date
            
        except Exception as e:
            finding_id = finding.vm_id if tool == "engine_risk" else get_vuln_id(finding, tool)
            error_msg = f"Error processing dates for reason '{reason}' of finding '{finding_id}': {str(e)}"
            logger.error(error_msg)
            raise RuntimeError(error_msg)

    def _create_exclusion(self, finding, date_fn, tool, reason, **kwargs):
        create_date, expired_date = self._date_reason_based(
            finding, date_fn, reason, tool, **kwargs
        )
        finding_id = ""
        if finding.vuln_id_from_tool:
            finding_id = finding.vuln_id_from_tool
        elif finding.vulnerability_ids:
            finding_id = finding.vulnerability_ids[0]["vulnerability_id"]
        
        return Exclusions(
            id=finding_id,
            where=self._get_where(finding, tool),
            create_date=create_date,
            expired_date=expired_date,
            severity=finding.severity.lower(),
            priority=finding.priority_classification.lower(),
            reason=reason,
        )

    def _create_report_exclusion(
        self, finding, date_fn, tool, reason, host_dd, **kwargs
    ):
        create_date, expired_date = self._date_reason_based(
            finding, date_fn, reason, tool, **kwargs
        )
        finding_id = ""
        if finding.vuln_id_from_tool:
            finding_id = finding.vuln_id_from_tool
        elif finding.id:
            finding_id = finding.id[0]["vulnerability_id"]
        
        return Exclusions(
            id=finding_id,
            where=self._get_where(finding, tool),
            create_date=create_date,
            expired_date=expired_date,
            severity=finding.severity,
            reason=reason,
            vm_id=str(finding.vm_id),
            vm_id_url=f"{host_dd}/finding/{finding.vm_id}",
            service=finding.service,
            tags=finding.tags,
        )

    def _create_report(self, finding, host_dd):
        return Report(
            vm_id=str(finding.id),
            vm_id_url=f"{host_dd}/finding/{finding.id}",
            id=finding.vulnerability_ids,
            vuln_id_from_tool=finding.vuln_id_from_tool,
            component_name=finding.component_name,
            component_version=finding.component_version,
            file_path=finding.file_path,
            endpoints=finding.endpoints,
            where=self._get_where(finding, "engine_risk"),
            tags=finding.tags,
            severity=finding.severity,
            age=finding.age,
            active=finding.active,
            risk_status=finding.risk_status,
            created=finding.created,
            publish_date=finding.publish_date,
            last_status_update=finding.last_status_update,
            accepted_risks=finding.accepted_risks,
            transfer_finding=finding.transfer_finding,
            epss_score=finding.epss_score,
            mitigated=finding.is_mitigated,
            vul_description=finding.description,
            risk_accepted=finding.risk_accepted,
            false_p=finding.false_p,
            out_of_scope=finding.out_of_scope,
            service=finding.service,
            unique_id_from_tool=finding.unique_id_from_tool,
            priority=finding.priority if finding.priority else 0.0,
            priority_classification=finding.priority_classification.lower(),
        )

    def _format_date_to_dd_format(self, date_string):
        return (
            format_date(date_string.split("T")[0], "%Y-%m-%d", "%d%m%Y")
            if date_string
            else None
        )

    def _extract_package_name(self, component_name):
        prefix, separator, suffix = component_name.rpartition("_")
        # only unwrap Maven-style "groupId_artifactId" (dotted groupId), keep other ecosystems intact
        if separator and "." in prefix:
            return suffix
        return component_name

    def _get_where(self, finding, tool):
        if tool == "engine_dependencies":
            return (
                finding.component_name.replace("_", ":")
                + ":"
                + finding.component_version
            )
        elif tool == "engine_container":
            return (
                self._extract_package_name(finding.component_name)
                + ":"
                + finding.component_version
            )
        elif tool == "engine_dast":
            return finding.endpoints
        elif tool == "engine_risk":
            for tag in finding.tags:
                return self._get_where(finding, tag)
            return finding.file_path
        else:
            return finding.file_path
