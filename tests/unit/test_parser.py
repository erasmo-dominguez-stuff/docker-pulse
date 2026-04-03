"""
Tests for src/utils/parser.py — TDD style.
Ciclo 1: parse un resultado vacío (sin vulnerabilidades).
"""

import json

from src.utils.parser import parse_trivy_json

EMPTY_TRIVY_OUTPUT = json.dumps(
    {
        "Results": [
            {
                "Target": "nginx:latest",
                "Vulnerabilities": None,
            }
        ]
    }
)


def test_parse_returns_scan_result_with_correct_target():
    result = parse_trivy_json(EMPTY_TRIVY_OUTPUT, "nginx:latest")

    assert result.target == "nginx:latest"


def test_parse_returns_trivy_as_scanner():
    result = parse_trivy_json(EMPTY_TRIVY_OUTPUT, "nginx:latest")

    assert result.scanner == "trivy"


def test_parse_empty_vulnerabilities_returns_empty_list():
    result = parse_trivy_json(EMPTY_TRIVY_OUTPUT, "nginx:latest")

    assert result.vulnerabilities == []


# ---------------------------------------------------------------------------
# Ciclo 2: un resultado con una vulnerabilidad
# ---------------------------------------------------------------------------

ONE_VULN_OUTPUT = json.dumps(
    {
        "Results": [
            {
                "Target": "nginx:latest",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1234",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1",
                        "FixedVersion": "1.1.2",
                        "Severity": "HIGH",
                        "Description": "A buffer overflow in openssl.",
                    }
                ],
            }
        ]
    }
)


def test_parse_one_vuln_returns_list_with_one_item():
    result = parse_trivy_json(ONE_VULN_OUTPUT, "nginx:latest")

    assert len(result.vulnerabilities) == 1


def test_parse_vuln_maps_id_correctly():
    result = parse_trivy_json(ONE_VULN_OUTPUT, "nginx:latest")

    assert result.vulnerabilities[0].id == "CVE-2024-1234"


def test_parse_vuln_maps_package_and_versions():
    result = parse_trivy_json(ONE_VULN_OUTPUT, "nginx:latest")
    vuln = result.vulnerabilities[0]

    assert vuln.package == "openssl"
    assert vuln.current_version == "1.1.1"
    assert vuln.fixed_in == "1.1.2"


def test_parse_vuln_severity_is_lowercased():
    result = parse_trivy_json(ONE_VULN_OUTPUT, "nginx:latest")

    assert result.vulnerabilities[0].severity == "high"


# ---------------------------------------------------------------------------
# Ciclo 3: casos edge
# ---------------------------------------------------------------------------


def test_parse_vuln_without_fixed_version_is_none():
    output = json.dumps(
        {
            "Results": [
                {
                    "Target": "alpine:3.10",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "PkgName": "musl",
                            "InstalledVersion": "1.1.22",
                            "Severity": "CRITICAL",
                            "Description": "No fix available yet.",
                            # FixedVersion ausente intencionalmente
                        }
                    ],
                }
            ]
        }
    )

    result = parse_trivy_json(output, "alpine:3.10")

    assert result.vulnerabilities[0].fixed_in is None


def test_parse_aggregates_vulns_from_multiple_results():
    output = json.dumps(
        {
            "Results": [
                {
                    "Target": "os packages",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "libc",
                            "InstalledVersion": "2.31",
                            "FixedVersion": "2.32",
                            "Severity": "MEDIUM",
                            "Description": "libc issue",
                        }
                    ],
                },
                {
                    "Target": "python packages",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0002",
                            "PkgName": "requests",
                            "InstalledVersion": "2.25.0",
                            "FixedVersion": "2.31.0",
                            "Severity": "LOW",
                            "Description": "requests issue",
                        }
                    ],
                },
            ]
        }
    )

    result = parse_trivy_json(output, "myapp:latest")

    assert len(result.vulnerabilities) == 2


def test_parse_results_with_no_results_key():
    result = parse_trivy_json(json.dumps({}), "scratch:latest")

    assert result.vulnerabilities == []
