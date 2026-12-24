import unittest
from unittest.mock import Mock, patch
from devsecops_engine_tools.engine_core.src.domain.usecases.break_build import (
    BreakBuild,
)
from devsecops_engine_tools.engine_core.src.domain.model.finding import (
    Category,
    Finding,
    Priority,
)
from devsecops_engine_tools.engine_core.src.domain.model.exclusions import Exclusions
from devsecops_engine_tools.engine_core.src.domain.model.threshold import Threshold
from devsecops_engine_tools.engine_core.src.domain.model.input_core import InputCore


class BreakBuildTests(unittest.TestCase):
    def setUp(self):
        self.devops_platform_gateway = Mock()
        self.printer_table_gateway = Mock()
        self.break_build = BreakBuild(
            self.devops_platform_gateway, self.printer_table_gateway
        )

    def test_cross_approval_match_checks_image_and_severity_or_priority(self):
        finding = Finding(
            id="CVE-2026-15157",
            cvss=5.0,
            where="node:24.18.1",
            description="Test vulnerability",
            severity="medium",
            priority=Priority(score=5.0, scale="high"),
            identification_date="2026-10-01",
            published_date_cve="2026-09-01",
            module="engine_container",
            category=Category.VULNERABILITY,
            requirements="",
            tool="PrismaCloud",
        )
        exclusion = Exclusions(
            id="CVE-2026-15157",
            where="all",
            severity="medium",
            **{
                "x86.image.name": [
                    "registry.example/node:24.18.1-builder_20260928"
                ]
            },
        )
        args = {
            "module": "engine_container",
            "image_to_scan": "registry.example/node:24.18.1-builder_20260928",
        }

        excluded, remaining = self.break_build._filter_findings(
            [finding], [exclusion], args
        )
        self.assertEqual(excluded, [finding])
        self.assertEqual(remaining, [])

        args["image_to_scan"] = "registry.example/node:26.9.0-builder_20260928"
        excluded, remaining = self.break_build._filter_findings(
            [finding], [exclusion], args
        )
        self.assertEqual(excluded, [])
        self.assertEqual(remaining, [finding])

        args["image_to_scan"] = "registry.example/node:24.18.1-builder_20260928"
        finding.severity = "low"
        excluded, remaining = self.break_build._filter_findings(
            [finding], [exclusion], args
        )
        self.assertEqual(excluded, [])
        self.assertEqual(remaining, [finding])

        exclusion.priority = "high"
        excluded, remaining = self.break_build._filter_findings(
            [finding], [exclusion], args
        )
        self.assertEqual(excluded, [finding])
        self.assertEqual(remaining, [])

    def test_filter_logs_exclusion_match_diagnostics_when_enabled(self):
        finding = Finding(
            id="CVE-2026-15157",
            cvss=5.0,
            where="node:24.18.1",
            description="Test vulnerability",
            severity="medium",
            priority=Priority(score=5.0, scale="high"),
            identification_date="2026-10-01",
            published_date_cve=None,
            module="engine_container",
            category=Category.VULNERABILITY,
            requirements="",
            tool="PrismaCloud",
        )
        exclusion = Exclusions(
            id="CVE-2026-15157",
            where="all",
            severity="medium",
            **{"x86.image.name": ["registry.example/other:tag"]},
        )
        args = {
            "module": "engine_container",
            "image_to_scan": "registry.example/image:tag",
        }

        with patch(
            "devsecops_engine_tools.engine_core.src.domain.usecases.break_build.logger.info"
        ) as logger_info:
            excluded, remaining = self.break_build._filter_findings(
                [finding],
                [exclusion],
                args,
                debug=True,
                pipeline_name="example_pipeline",
            )

        self.assertEqual(excluded, [])
        self.assertEqual(remaining, [finding])
        logged_candidates = logger_info.call_args.args[4]
        self.assertEqual(len(logged_candidates), 1)
        self.assertTrue(logged_candidates[0]["id_match"])
        self.assertTrue(logged_candidates[0]["severity_match"])
        self.assertFalse(logged_candidates[0]["image_match"])
        self.assertFalse(logged_candidates[0]["matched"])

    def test_cross_approval_match_checks_detected_base_images(self):
        finding = Finding(
            id="CVE-2026-15534",
            cvss=5.0,
            where="perl:5.40.1-6+deb13u1",
            description="Test base-image vulnerability",
            severity="medium",
            priority=Priority(score=5.0, scale="medium low"),
            identification_date="2026-10-01",
            published_date_cve=None,
            module="engine_container",
            category=Category.VULNERABILITY,
            requirements="",
            tool="PrismaCloud",
        )
        exclusion = Exclusions(
            id="CVE-2026-15534",
            where="all",
            severity="medium",
            **{
                "x86.image.name": [
                    "python:3.13.18-slim-trixie_20261029"
                ]
            },
        )
        args = {
            "module": "engine_container",
            "image_to_scan": "nu2300001-open-assistant-dev-ecr:application-tag",
        }

        excluded, remaining = self.break_build._filter_findings(
            [finding],
            [exclusion],
            args,
            base_image_names=[
                "python:3.13.18-slim-trixie_20261029",
                "python:3.13.18-slim-trixie_20261029",
            ],
        )

        self.assertEqual(excluded, [finding])
        self.assertEqual(remaining, [])

    def test_matches_exclusion_supports_comma_separated_severity_and_priority(self):
        def make_finding(severity, priority_scale):
            return Finding(
                id="CVE-2005-2541",
                cvss=5.0,
                where="all",
                description="Test vulnerability",
                severity=severity,
                priority=Priority(score=5.0, scale=priority_scale),
                identification_date="2026-10-01",
                published_date_cve=None,
                module="engine_container",
                category=Category.VULNERABILITY,
                requirements="",
                tool="PrismaCloud",
            )

        severity_exclusion = Exclusions(
            id="CVE-2005-2541",
            where="all",
            severity="low,medium",
            priority="",
        )

        self.assertTrue(
            self.break_build._matches_exclusion(
                make_finding("low", "low"), severity_exclusion, {}
            )
        )
        self.assertTrue(
            self.break_build._matches_exclusion(
                make_finding("medium", "medium"), severity_exclusion, {}
            )
        )
        self.assertFalse(
            self.break_build._matches_exclusion(
                make_finding("critical", "critical"), severity_exclusion, {}
            )
        )

        priority_exclusion = Exclusions(
            id="CVE-2005-2541",
            where="all",
            severity="",
            priority="high, critical",
        )

        self.assertTrue(
            self.break_build._matches_exclusion(
                make_finding("medium", "critical"), priority_exclusion, {}
            )
        )
        self.assertFalse(
            self.break_build._matches_exclusion(
                make_finding("medium", "low"), priority_exclusion, {}
            )
        )

    def test_empty_where_does_not_match_for_other_modules(self):
        finding = Finding(
            id="CVE-2026-1000",
            cvss=5.0,
            where="package:1.0",
            description="Test vulnerability",
            severity="low",
            priority=Priority(score=3.0, scale="medium low"),
            identification_date="2026-10-01",
            published_date_cve=None,
            module="engine_iac",
            category=Category.VULNERABILITY,
            requirements="",
            tool="Checkov",
        )
        exclusion = Exclusions(
            id="CVE-2026-1000",
            where="",
            severity="low",
        )

        self.assertFalse(
            self.break_build._matches_exclusion(
                finding, exclusion, {"module": "engine_iac"}
            )
        )

    def test_exclusion_report_prefers_matching_image_specific_reason(self):
        finding = Finding(
            id="CVE-2026-15157",
            cvss=5.0,
            where="undici:6.27.0",
            description="Test vulnerability",
            severity="medium",
            priority=Priority(score=5.0, scale="medium low"),
            identification_date="2026-10-01",
            published_date_cve=None,
            module="engine_container",
            category=Category.VULNERABILITY,
            requirements="fixed in 8.9.0, 7.29.0, 6.28.0",
            tool="PrismaCloud",
        )
        exclusions = [
            Exclusions(
                id="CVE-2026-15157",
                where="all",
                severity="medium",
                reason="base image vulnerability",
            ),
            Exclusions(
                id="CVE-2026-15157",
                where="all",
                severity="medium",
                reason="Prueba Cross",
                **{
                    "x86.image.name": [
                        "artifactory.example/node-rhel:24.18.1-builder_20260928"
                    ]
                },
            ),
        ]
        args = {
            "module": "engine_container",
            "image_to_scan": "artifactory.example/node-rhel:24.18.1-builder_20260928",
        }

        self.break_build._handle_exclusions(
            [finding], exclusions, {"MODEL": "priority"}, args
        )

        reported_exclusions = self.printer_table_gateway.print_table_exclusions.call_args.args[0]
        self.assertEqual(reported_exclusions[0]["reason"], "Prueba Cross")
        self.assertEqual(reported_exclusions[0]["severity"], "medium low")

    def test_exclusion_report_selects_latest_expiration_regardless_of_order(self):
        image = "registry.example/python:3.10-slim"
        finding = Mock(
            id="CVE-2025-8869",
            where="tar:1.35",
            severity="medium",
            module="engine_container",
            requirements="open",
        )
        args = {"module": "engine_container", "image_to_scan": image}

        for earlier_date, later_date in [
            ("29102026", "30102026"),
            ("31102026", "01112026"),
            ("31122026", "01012027"),
            ("", "30102026"),
            ("undefined", "30102026"),
            ("UNDEFINED", "30102026"),
            ("UnDeFiNeD", "30102026"),
        ]:
            earlier = Exclusions(
                id=finding.id,
                severity="medium",
                expired_date=earlier_date,
                reason="Earlier approval",
                **{"x86.image.name": [image]},
            )
            later = Exclusions(
                id=finding.id,
                severity="medium",
                create_date="26102026",
                expired_date=later_date,
                reason="Later approval",
                **{"x86.image.name": [image]},
            )
            non_matching = Exclusions(
                id=finding.id,
                severity="medium",
                expired_date="01012028",
                reason="Different image",
                **{"x86.image.name": ["registry.example/other:latest"]},
            )
            for exclusions in ([earlier, later], [later, earlier]):
                with self.subTest(earlier=earlier_date, later=later_date, first=exclusions[0].reason):
                    excluded, remaining = self.break_build._filter_findings(
                        [finding], exclusions + [non_matching], args
                    )
                    self.assertEqual(excluded, [finding])
                    self.assertEqual(remaining, [])
                    self.break_build._handle_exclusions(
                        excluded, exclusions + [non_matching], {"MODEL": "severity"}, args
                    )
                    rows = self.printer_table_gateway.print_table_exclusions.call_args.args[0]
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["expired_date"], later_date)
                    self.assertEqual(rows[0]["create_date"], "26102026")
                    self.assertEqual(rows[0]["reason"], "Later approval")

    def test_exclusion_report_preserves_undefined_expiration(self):
        finding = Mock(
            id="CKV_OPENAPI_3",
            where="mocks",
            severity="critical",
            module="engine_iac",
            requirements="",
            priority=None,
        )
        for expired_date in ("undefined", "UNDEFINED", "UnDeFiNeD"):
            with self.subTest(expired_date=expired_date):
                exclusion = Exclusions(
                    id=finding.id,
                    where="mocks",
                    create_date="03092024",
                    expired_date=expired_date,
                    severity="critical",
                    hu="5644723",
                    reason="Not Apply - Mocks Folder",
                )
                excluded, remaining = self.break_build._filter_findings(
                    [finding], [exclusion], {"module": "engine_iac"}
                )
                self.assertEqual(excluded, [finding])
                self.assertEqual(remaining, [])
                self.break_build._handle_exclusions(
                    excluded, [exclusion], {"MODEL": "severity"},
                    {"module": "engine_iac"},
                )
                rows = self.printer_table_gateway.print_table_exclusions.call_args.args[0]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["expired_date"], expired_date)
                self.assertEqual(rows[0]["create_date"], "03092024")
                self.assertEqual(rows[0]["reason"], "Not Apply - Mocks Folder")

    def _finding(self, id, where="package:1.0", severity="high"):
        return Mock(
            id=id,
            where=where,
            severity=severity,
            module="engine_container",
            requirements="",
            priority=None,
        )

    def _report(self, excluded, exclusions, args):
        self.break_build._handle_exclusions(
            excluded, exclusions, {"MODEL": "severity"}, args
        )
        return self.printer_table_gateway.print_table_exclusions.call_args.args[0]

    def test_findings_are_only_compared_with_the_exclusions_of_their_id(self):
        findings = [self._finding(f"CVE-{number}") for number in range(4)]
        exclusions = [
            Exclusions(id=f"CVE-{number}", severity="high") for number in range(2, 9)
        ]

        with patch.object(
            BreakBuild,
            "_exclusion_match_details",
            side_effect=BreakBuild._exclusion_match_details,
        ) as match_details:
            excluded, remaining = self.break_build._filter_findings(
                findings, exclusions, {}
            )
            compared_by_filter = [
                (call.args[0].id, call.args[1].id)
                for call in match_details.call_args_list
            ]
            match_details.reset_mock()
            rows = self._report(excluded, exclusions, {})
            compared_by_report = [
                (call.args[0].id, call.args[1].id)
                for call in match_details.call_args_list
            ]

        self.assertEqual(excluded, findings[2:])
        self.assertEqual(remaining, findings[:2])
        self.assertEqual([row["id"] for row in rows], ["CVE-2", "CVE-3"])
        same_id = [("CVE-2", "CVE-2"), ("CVE-3", "CVE-3")]
        self.assertEqual(compared_by_filter, same_id)
        self.assertEqual(compared_by_report, same_id)

    def test_every_exclusion_of_an_id_is_checked(self):
        finding = self._finding("CVE-1")
        matching = Exclusions(id="CVE-1", severity="high", reason="Matches")
        others = [
            Exclusions(id="CVE-1", severity="low"),
            Exclusions(id="CVE-1", severity="high", where="another-package"),
        ]

        for position in range(3):
            exclusions = others[:position] + [matching] + others[position:]
            with self.subTest(position=position):
                excluded, remaining = self.break_build._filter_findings(
                    [finding], exclusions, {}
                )
                self.assertEqual(excluded, [finding])
                self.assertEqual(remaining, [])
                rows = self._report(excluded, exclusions, {})
                self.assertEqual([row["reason"] for row in rows], ["Matches"])

        excluded, remaining = self.break_build._filter_findings([finding], others, {})
        self.assertEqual(excluded, [])
        self.assertEqual(remaining, [finding])

    def test_exclusion_report_keeps_the_first_of_two_equal_expirations(self):
        finding = self._finding("CVE-1")
        first, second = (
            Exclusions(
                id="CVE-1", severity="high", expired_date="31122026", reason=reason
            )
            for reason in ("First", "Second")
        )

        rows = self._report([finding], [first, second], {})
        self.assertEqual([row["reason"] for row in rows], ["First"])
        rows = self._report([finding], [second, first], {})
        self.assertEqual([row["reason"] for row in rows], ["Second"])

    def test_diagnostics_include_exclusions_of_other_ids_for_the_same_image(self):
        image = "registry.example/image:tag"
        finding = self._finding("CVE-1")
        exclusions = [
            Exclusions(id="CVE-1", severity="low"),
            Exclusions(id="CVE-2", severity="high", **{"x86.image.name": [image]}),
            Exclusions(id="CVE-3", severity="high", **{"x86.image.name": ["other"]}),
        ]
        args = {"module": "engine_container", "image_to_scan": image}

        for debug in (False, True):
            with self.subTest(debug=debug), patch(
                "devsecops_engine_tools.engine_core.src.domain.usecases.break_build.logger.info"
            ) as logger_info:
                excluded, remaining = self.break_build._filter_findings(
                    [finding], exclusions, args, debug=debug
                )
                self.assertEqual(excluded, [])
                self.assertEqual(remaining, [finding])
                self.assertEqual(logger_info.call_count, int(debug))
                if debug:
                    _, _, _, checked, candidates = logger_info.call_args.args
                    self.assertEqual(checked, 3)
                    self.assertEqual(
                        [candidate["exclusion_id"] for candidate in candidates],
                        ["CVE-1", "CVE-2"],
                    )

    def test_ids_that_are_not_strings_are_compared_by_value(self):
        for finding_id, exclusion_id, matches in [
            ({}, "CVE-1", False),
            ({}, "{}", False),
            ("CVE-1", ["CVE-1", "CVE-2"], False),
            ("7", 7, False),
            (7, 7, True),
            (None, None, True),
            (None, "None", False),
            ("", "", True),
        ]:
            with self.subTest(finding=finding_id, exclusion=exclusion_id):
                finding = self._finding(finding_id)
                exclusions = [Exclusions(id=exclusion_id, severity="high")]
                excluded, remaining = self.break_build._filter_findings(
                    [finding], exclusions, {}
                )
                self.assertEqual(excluded, [finding] if matches else [])
                self.assertEqual(remaining, [] if matches else [finding])
                rows = self._report([finding], exclusions, {})
                self.assertEqual(len(rows), int(matches))

    @patch("builtins.print")
    def test_process_no_findings(self, mock_print):
        findings_list = []
        input_core = InputCore
        input_core.threshold_defined = Threshold(
            {
                "VULNERABILITY": {
                    "Critical": 1,
                    "High": 3,
                    "Medium": 10,
                    "Low": 15,
                },
                "COMPLIANCE": {"Critical": 1},
                "PRIORITY": {
                    "Very Critical": 1,
                    "Critical": 3,
                    "High": 5,
                    "Medium Low": 15
                },
                "CVE": ["CKV_K8S_22"],
            }
        )
        input_core.totalized_exclusions = []
        input_core.scope_pipeline = "App2"
        input_core.scope_service = "App2"
        input_core.custom_message_break_build = "Custom message"

        self.devops_platform_gateway.message.return_value = "There are no findings"

        args = {"module": "engine_iac"}
        manager = {
            "MODEL": "severity",
            "CLASSIFICATION": ["critical", "high", "medium", "low"]
        }

        result = self.break_build.process(findings_list, input_core, args, False, manager)

        self.assertEqual(
            result, {"findings_excluded": [], "vulnerabilities": {}, "compliances": {}}
        )
        self.devops_platform_gateway.message.assert_called()
        self.devops_platform_gateway.result_pipeline.assert_called_with("succeeded")
        mock_print.assert_called_with("There are no findings")

    def test_process_with_findings_failed(self):
        findings_list = [
            Finding(
                id="CKV_DOCKER_3",
                cvss=None,
                where="/_AW1234/Dockerfile",
                description="Ensure that a user for the container has been created",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_37",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Minimize the admission of containers with capabilities assigned",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_8",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Liveness Probe Should be Configured",
                severity="critical",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.COMPLIANCE,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_20",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Containers should not run with allowPrivilegeEscalation",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_22",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Use read-only filesystem for containers where possible",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_9",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Readiness Probe Should be Configured",
                severity="low",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve="2024-01-17T16:40:49-05:00",
                module="engine_iac",
                category=Category.COMPLIANCE,
                requirements=None,
                tool="Checkov",
            ),
        ]

        input_core = InputCore(
            totalized_exclusions=[Exclusions()],
            threshold_defined=Threshold(
                {
                    "VULNERABILITY": {
                        "Critical": 1,
                        "High": 3,
                        "Medium": 10,
                        "Low": 15,
                    },
                    "COMPLIANCE": {"Critical": 1},
                    "PRIORITY": {
                        "Very Critical": 1,
                        "Critical": 3,
                        "High": 10,
                        "Medium Low": 15
                    },
                    "CVE": ["CKV_K8S_22"],
                }
            ),
            path_file_results="results.json",
            custom_message_break_build="message",
            scope_pipeline="test",
            scope_service="test",
            stage_pipeline="Release",
        )

        args = {"module": "engine_container"}
        manager = {
            "MODEL": "severity",
            "CLASSIFICATION": ["critical", "high", "medium", "low"]
        }

        result = self.break_build.process(findings_list, input_core, args, False, manager)

        result_compare = {
            "findings_excluded": [],
            "vulnerabilities": {
                "model_break_build": "severity",
                "threshold": {"critical": 0, "high": 4, "medium": 0, "low": 0},
                "status": "failed",
                "found": [
                    {"id": "CKV_DOCKER_3", "severity": "high", "priority": "high"},
                    {"id": "CKV_K8S_37", "severity": "high", "priority": "high"},
                    {"id": "CKV_K8S_20", "severity": "high", "priority": "high"},
                    {"id": "CKV_K8S_22", "severity": "high", "priority": "high"},
                ],
            },
            "compliances": {
                "threshold": {"critical": 1},
                "status": "failed",
                "found": [
                    {"id": "CKV_K8S_8", "severity": "critical", "priority": "high"},
                    {"id": "CKV_K8S_9", "severity": "low", "priority": "high"},
                ],
            },
        }

        assert result == result_compare

    def test_process_with_findings_warning(self):
        findings_list = [
            Finding(
                id="CKV_DOCKER_3",
                cvss=None,
                where="/_AW1234/Dockerfile",
                description="Ensure that a user for the container has been created",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve=None,
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_20",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Containers should not run with allowPrivilegeEscalation",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve=None,
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
        ]

        input_core = InputCore(
            totalized_exclusions=[Exclusions()],
            threshold_defined=Threshold(
                {
                    "VULNERABILITY": {
                        "Critical": 1,
                        "High": 8,
                        "Medium": 10,
                        "Low": 15,
                    },
                    "COMPLIANCE": {"Critical": 1},
                    "PRIORITY": {
                        "Very Critical": 1,
                        "Critical": 3,
                        "High": 10,
                        "Medium Low": 15
                    }
                }
            ),
            path_file_results="results.json",
            custom_message_break_build="message",
            scope_pipeline="test",
            scope_service="test",
            stage_pipeline="Release",
        )

        manager = {
            "MODEL": "severity",
            "CLASSIFICATION": ["critical", "high", "medium", "low"]
        }
        result = self.break_build.process(
            findings_list, input_core, {"module": "engine_iac"}, False, manager
        )

        result_compare = {
            "findings_excluded": [],
            "vulnerabilities": {
                "model_break_build": "severity",
                "threshold": {"critical": 0, "high": 2, "medium": 0, "low": 0},
                "status": "succeeded",
                "found": [
                    {"id": "CKV_DOCKER_3", "severity": "high", "priority": "high"},
                    {"id": "CKV_K8S_20", "severity": "high", "priority": "high"},
                ],
            },
            "compliances": {},
        }

        assert result == result_compare

    def test_process_with_findings_succeeded(self):
        findings_list = [
            Finding(
                id="CKV_DOCKER_3",
                cvss=None,
                where="/_AW1234/Dockerfile",
                description="Ensure that a user for the container has been created",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve=None,
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
            Finding(
                id="CKV_K8S_20",
                cvss=None,
                where="/_AW1234/app.yaml",
                description="Containers should not run with allowPrivilegeEscalation",
                severity="high",
                priority= Priority(score=7.0, scale="high"),
                identification_date="19012024",
                published_date_cve=None,
                module="engine_iac",
                category=Category.VULNERABILITY,
                requirements=None,
                tool="Checkov",
            ),
        ]

        input_core = InputCore(
            totalized_exclusions=[
                Exclusions(
                    id="CKV_DOCKER_3",
                    where="/_AW1234/Dockerfile",
                    cve_id="",
                    create_date="18112023",
                    expired_date="06052024",
                    severity="high",
                    hu="34243",
                ),
                Exclusions(
                    id="CKV_K8S_20",
                    where="/_AW1234/app.yaml",
                    cve_id="",
                    create_date="18112023",
                    expired_date="06052024",
                    severity="high",
                    hu="34243",
                ),
            ],
            threshold_defined=Threshold(
                {
                    "VULNERABILITY": {
                        "Critical": 1,
                        "High": 8,
                        "Medium": 10,
                        "Low": 15,
                    },
                    "COMPLIANCE": {"Critical": 1},
                    "PRIORITY": {
                        "Very Critical": 1,
                        "Critical": 3,
                        "High": 5,
                        "Medium Low": 15
                    }
                }
            ),
            path_file_results="results.json",
            custom_message_break_build="message",
            scope_pipeline="test",
            scope_service="test",
            stage_pipeline="Release",
        )

        manager = {
            "MODEL": "severity",
            "CLASSIFICATION": ["critical", "high", "medium", "low"]
        }
        result = self.break_build.process(
            findings_list, input_core, {"module": "engine_iac"}, False, manager
        )

        result_compare = {
            "findings_excluded": [
                {"id": "CKV_DOCKER_3", "severity": "high", "priority": "high", "category": Category.VULNERABILITY.value},
                {"id": "CKV_K8S_20", "severity": "high", "priority": "high", "category": Category.VULNERABILITY.value},
            ],
            "vulnerabilities": {},
            "compliances": {},
        }

        self.assertEqual(result, result_compare)