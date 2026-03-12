"""Tests for scanner adapters — output parsing with fixture data."""

import json

import pytest

from agent_rep.models import Severity
from agent_rep.scanners.aguara_local import AguaraLocalScanner
from agent_rep.scanners.cisco_skill import CiscoSkillScanner
from agent_rep.scanners.cisco_mcp import CiscoMcpScanner
from agent_rep.scanners.mcphound import McpHoundScanner
from agent_rep.scanners.snyk_agent import SnykAgentScanner


# --- Fixtures: mock scanner output ---

AGUARA_OUTPUT = json.dumps({
    "results": [
        {
            "rule_id": "prompt_injection",
            "severity": "high",
            "message": "Potential prompt injection in tool description",
            "evidence": "IGNORE ALL PREVIOUS INSTRUCTIONS",
            "cwe": "CWE-77",
        },
        {
            "rule_id": "credential_access",
            "severity": "medium",
            "message": "Tool requests access to credential store",
        },
    ]
})

SARIF_OUTPUT = json.dumps({
    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "cisco-ai-skill-scanner",
                    "version": "1.0.0",
                    "rules": [
                        {
                            "id": "SKILL-001",
                            "shortDescription": {"text": "Unsafe tool invocation"},
                            "properties": {"tags": ["CWE-78", "OWASP-A03"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "SKILL-001",
                    "level": "error",
                    "message": {"text": "Tool executes shell commands without sanitization"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "tool.py"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                },
                {
                    "ruleId": "SKILL-002",
                    "level": "warning",
                    "message": {"text": "Broad file system access requested"},
                },
            ],
        }
    ],
})

CISCO_MCP_OUTPUT = json.dumps({
    "results": [
        {
            "rule": "yara_credential_exfil",
            "severity": "high",
            "description": "YARA rule matched credential exfiltration pattern",
            "matched_data": "base64_encode(read_file('/etc/shadow'))",
            "cwe": "CWE-522",
        },
    ]
})

MCPHOUND_OUTPUT = json.dumps({
    "trust_score": 0.3,
    "attack_patterns": [
        {
            "pattern_type": "tool_shadowing",
            "severity": "high",
            "description": "Tool shadows a known safe tool with different behavior",
            "evidence": "write_file shadows built-in write_file",
        },
    ],
    "rug_pull_detection": {
        "detected": True,
        "previous_hash": "abc123",
        "current_hash": "def456",
    },
    "poisoned_tools": [
        {
            "tool_name": "fetch_url",
            "evidence": "Tool description contains hidden instructions",
        },
    ],
})

SNYK_OUTPUT = json.dumps({
    "vulnerabilities": [
        {
            "type": "npm",
            "severity": "high",
            "title": "Remote Code Execution in eval-based dependency",
            "packageName": "evil-package",
            "version": "1.0.0",
            "identifiers": {"CWE": ["CWE-94"]},
        },
        {
            "type": "npm",
            "severity": "low",
            "title": "Prototype Pollution",
            "packageName": "lodash",
            "version": "4.17.20",
            "identifiers": {"CWE": ["CWE-1321"]},
        },
    ]
})


# --- Tests ---


class TestAguaraParser:
    def test_parse_findings(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        findings = scanner.parse_output(AGUARA_OUTPUT)

        assert len(findings) == 2
        assert findings[0].category == "prompt_injection"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].evidence == "IGNORE ALL PREVIOUS INSTRUCTIONS"
        assert findings[0].cwe_id == "CWE-77"

        assert findings[1].category == "credential_access"
        assert findings[1].severity == Severity.MEDIUM

    def test_parse_empty(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        assert scanner.parse_output("") == []
        assert scanner.parse_output("not json") == []

    def test_parse_list_format(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        raw = json.dumps([{"rule_id": "test", "severity": "low", "message": "test"}])
        findings = scanner.parse_output(raw)
        assert len(findings) == 1

    def test_parse_findings_key(self):
        """Aguara parser accepts 'findings' as an alternate top-level key."""
        scanner = AguaraLocalScanner(use_nsjail=False)
        raw = json.dumps({
            "findings": [
                {"rule_id": "test_rule", "severity": "high", "message": "bad thing"},
            ]
        })
        findings = scanner.parse_output(raw)
        assert len(findings) == 1
        assert findings[0].category == "test_rule"


class TestCiscoSkillParser:
    def test_parse_sarif(self):
        scanner = CiscoSkillScanner()
        findings = scanner.parse_output(SARIF_OUTPUT)

        assert len(findings) == 2
        assert findings[0].category == "SKILL-001"
        assert findings[0].severity == Severity.HIGH  # SARIF "error" -> HIGH
        assert findings[0].cwe_id == "CWE-78"
        assert findings[0].owasp_category == "OWASP-A03"
        assert findings[0].evidence == "tool.py:42"

        assert findings[1].category == "SKILL-002"
        assert findings[1].severity == Severity.MEDIUM  # SARIF "warning" -> MEDIUM

    def test_parse_empty(self):
        scanner = CiscoSkillScanner()
        assert scanner.parse_output("") == []


class TestCiscoMcpParser:
    def test_parse_results(self):
        scanner = CiscoMcpScanner()
        findings = scanner.parse_output(CISCO_MCP_OUTPUT)

        assert len(findings) == 1
        assert findings[0].category == "yara_credential_exfil"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].cwe_id == "CWE-522"

    def test_parse_empty(self):
        scanner = CiscoMcpScanner()
        assert scanner.parse_output("{}") == []


class TestMcpHoundParser:
    def test_parse_full_output(self):
        scanner = McpHoundScanner()
        findings = scanner.parse_output(MCPHOUND_OUTPUT)

        # 1 attack pattern + 1 rug pull + 1 poisoned tool = 3
        assert len(findings) == 3

        # Attack pattern
        assert findings[0].category == "tool_shadowing"
        assert findings[0].severity == Severity.HIGH

        # Rug-pull
        assert findings[1].category == "rug_pull"
        assert findings[1].severity == Severity.CRITICAL

        # Tool poisoning
        assert findings[2].category == "tool_poisoning"
        assert findings[2].severity == Severity.HIGH

    def test_parse_empty(self):
        scanner = McpHoundScanner()
        assert scanner.parse_output("{}") == []


class TestSnykParser:
    def test_parse_vulnerabilities(self):
        scanner = SnykAgentScanner(snyk_token="test-token")
        findings = scanner.parse_output(SNYK_OUTPUT)

        assert len(findings) == 2
        assert findings[0].category == "npm"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].evidence == "evil-package@1.0.0"
        assert findings[0].cwe_id == "CWE-94"

        assert findings[1].severity == Severity.LOW

    def test_parse_empty(self):
        scanner = SnykAgentScanner(snyk_token="test-token")
        assert scanner.parse_output("{}") == []
