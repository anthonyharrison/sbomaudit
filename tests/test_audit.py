# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json
import os
import tempfile
import unittest
from unittest.mock import patch

import requests
from lib4sbom.parser import SBOMParser

from sbomaudit.audit import SBOMaudit


class FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self.payload = payload

    def json(self):
        return self.payload


class FakeSBOMParser:
    def __init__(self, purl, name="lodash", properties=None):
        package = {
            "id": "package-id",
            "name": name,
            "version": "4.17.21",
            "supplier": "example",
            "licenseconcluded": "MIT",
            "externalreference": [["PACKAGE_MANAGER", "purl", purl]],
        }
        if properties:
            package["property"] = properties
        self.package = package

    def get_packages(self):
        return [self.package]

    def get_files(self):
        return []

    def get_relationships(self):
        return [
            {
                "source": "root",
                "target": self.package["name"],
                "relationship": "DEPENDS_ON",
            }
        ]

    def get_document(self):
        return {
            "type": "cyclonedx",
            "version": "1.5",
            "created": "2024-01-01T00:00:00Z",
            "creator": [["tool", "test"]],
        }


def package_reports(purl, name="lodash", offline=True, properties=None):
    audit = SBOMaudit(
        options={
            "offline": offline,
            "purlcheck": True,
            "license_check": False,
            "verbose": True,
        },
        output="audit.json",
    )
    audit.audit_sbom(FakeSBOMParser(purl, name=name, properties=properties))
    return audit.get_audit()["packages"][0]["reports"]


def report_state(reports, prefix):
    matches = [report for report in reports if report["text"].startswith(prefix)]
    if not matches:
        return None, None
    return matches[0]["state"], matches[0]["text"]


class TestPurlAudit(unittest.TestCase):
    def test_purl_package_name_includes_namespace(self):
        audit = SBOMaudit(options={}, output="audit.json")
        self.assertEqual(
            audit.purl_package_name(
                {"type": "npm", "namespace": "@babel", "name": "core"}
            ),
            "@babel/core",
        )
        self.assertEqual(
            audit.purl_package_name(
                {
                    "type": "maven",
                    "namespace": "org.apache.commons",
                    "name": "commons-lang3",
                }
            ),
            "org.apache.commons:commons-lang3",
        )

    def test_invalid_purl_syntax_is_reported(self):
        reports = package_reports("not-a-purl")
        state, text = report_state(reports, "PURL included for package lodash")
        self.assertEqual(state, "Fail")
        self.assertIn("must always start with pkg", text)

    def test_type_specific_purl_rules_are_reported(self):
        reports = package_reports("pkg:pypi/namespace/package@1.0", name="package")
        state, text = report_state(reports, "PURL included for package package")
        self.assertEqual(state, "Fail")
        self.assertIn("Namespace is prohibited for pypi", text)

    def test_parser_purl_correction_is_not_treated_as_valid(self):
        reports = package_reports(
            "pkg:pypi/package@1.0",
            name="package",
            properties=[
                [
                    "PURL Comments",
                    "pkg:pypi/namespace/package@1.0 is not a valid PURL",
                ]
            ],
        )
        state, text = report_state(reports, "PURL included for package package")
        self.assertEqual(state, "Fail")
        self.assertIn("pkg:pypi/namespace/package@1.0 is not a valid PURL", text)

    def test_scoped_npm_name_is_compatible_with_canonical_purl_name(self):
        reports = package_reports("pkg:npm/%40babel/core@7.0.0", name="@babel/core")
        state, _ = report_state(
            reports, "PURL name compatible with package @babel/core"
        )
        self.assertEqual(state, "Pass")

    def test_missing_registry_package_is_reported(self):
        response = FakeResponse(404, {"error": "not found"})
        with patch("sbomaudit.audit.requests.get", return_value=response) as get:
            reports = package_reports(
                "pkg:npm/%40scope/nonexistent-test-package@1.0.0",
                name="@scope/nonexistent-test-package",
                offline=False,
            )
        state, text = report_state(
            reports, "PURL package exists for package @scope/nonexistent-test-package"
        )
        self.assertEqual(state, "Fail")
        self.assertIn("@scope/nonexistent-test-package not found", text)
        self.assertIn(
            "registries/npmjs.org/packages/@scope/nonexistent-test-package",
            get.call_args[0][0],
        )

    def test_custom_repository_purl_does_not_use_default_registry(self):
        response = FakeResponse(
            200,
            {
                "name": "com.example:internal-lib",
                "latest_release_number": "2.0",
                "latest_release_published_at": "2024-01-01T00:00:00.000000Z",
            },
        )
        with patch("sbomaudit.audit.requests.get", return_value=response) as get:
            reports = package_reports(
                "pkg:maven/com.example/internal-lib@1.0"
                "?repository_url=https:%2F%2Frepo.example.com%2Fmaven",
                name="internal-lib",
                offline=False,
            )
        state, _ = report_state(
            reports, "PURL package exists for package internal-lib"
        )
        self.assertIsNone(state)
        state, _ = report_state(
            reports, "Using latest version of package internal-lib"
        )
        self.assertIsNone(state)
        self.assertEqual(get.call_count, 0)

    def test_custom_repository_pypi_purl_does_not_use_default_registry(self):
        with patch("sbomaudit.audit.requests.get") as get:
            reports = package_reports(
                "pkg:pypi/internal-lib@1.0"
                "?repository_url=https:%2F%2Fpypi.example.com%2Fsimple",
                name="internal-lib",
                offline=False,
            )
        state, _ = report_state(
            reports, "Using latest version of package internal-lib"
        )
        self.assertIsNone(state)
        self.assertEqual(get.call_count, 0)

    def test_existing_registry_package_passes(self):
        response = FakeResponse(
            200,
            {
                "name": "lodash",
                "latest_release_number": "4.18.1",
                "latest_release_published_at": "2024-01-01T00:00:00.000000Z",
            },
        )
        with patch("sbomaudit.audit.requests.get", return_value=response) as get:
            reports = package_reports(
                "pkg:npm/lodash@4.17.21",
                offline=False,
            )
        state, _ = report_state(reports, "PURL package exists for package lodash")
        self.assertEqual(state, "Pass")
        self.assertEqual(get.call_count, 1)
        state, text = report_state(reports, "Using latest version of package lodash")
        self.assertEqual(state, "Fail")
        self.assertIn("latest is 4.18.1", text)

    def test_composer_purls_use_packagist_registry(self):
        audit = SBOMaudit(options={}, output="audit.json")
        response = FakeResponse(200, {"name": "monolog/monolog"})
        with patch("sbomaudit.audit.requests.get", return_value=response) as get:
            self.assertTrue(audit.package_exists("monolog/monolog", "composer"))
        self.assertIn(
            "registries/packagist.org/packages/monolog/monolog",
            get.call_args[0][0],
        )

    def test_registry_errors_do_not_create_false_existence_failures(self):
        with patch(
            "sbomaudit.audit.requests.get",
            side_effect=requests.RequestException("network unavailable"),
        ):
            reports = package_reports(
                "pkg:npm/lodash@4.17.21",
                offline=False,
            )
        state, _ = report_state(reports, "PURL package exists for package lodash")
        self.assertIsNone(state)

    def test_real_cyclonedx_parser_preserves_original_invalid_purl_finding(self):
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": "package-id",
                    "name": "package",
                    "version": "1.0",
                    "purl": "pkg:pypi/namespace/package@1.0",
                }
            ],
        }
        fd, filename = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w") as sbom_file:
                json.dump(sbom, sbom_file)
            parser = SBOMParser()
            parser.parse_file(filename)
            audit = SBOMaudit(
                options={"offline": True, "purlcheck": True, "license_check": False},
                output="audit.json",
            )
            audit.audit_sbom(parser)
            reports = audit.get_audit()["packages"][0]["reports"]
            state, text = report_state(reports, "PURL included for package package")
            self.assertEqual(state, "Fail")
            self.assertIn("pkg:pypi/namespace/package@1.0 is not a valid PURL", text)
        finally:
            os.unlink(filename)


if __name__ == "__main__":
    unittest.main()
