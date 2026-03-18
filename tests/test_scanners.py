"""Tests for scanner adapters — output parsing with fixture data."""

import json
import subprocess
from unittest.mock import AsyncMock, patch

import pytest

from agent_rep.models import Severity
from agent_rep.scanners.aguara_local import AguaraLocalScanner
from agent_rep.scanners.cisco_mcp import CiscoMcpScanner
from agent_rep.scanners.cisco_skill import CiscoSkillScanner
from agent_rep.scanners.mcphound import McpHoundScanner
from agent_rep.scanners.snyk_agent import SnykAgentScanner

# --- Fixtures: mock scanner output ---

AGUARA_OUTPUT = json.dumps({
    "findings": [
        {
            "rule_id": "prompt_injection",
            "severity": 3,
            "description": "Potential prompt injection in tool description",
            "matched_text": "IGNORE ALL PREVIOUS INSTRUCTIONS",
            "cwe": "CWE-77",
        },
        {
            "rule_id": "credential_access",
            "severity": 2,
            "description": "Tool requests access to credential store",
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

CISCO_MCP_OUTPUT = json.dumps([
    {
        "status": "completed",
        "is_safe": False,
        "findings": {
            "yara_analyzer": {
                "severity": "HIGH",
                "threat_names": ["CREDENTIAL HARVESTING"],
                "threat_summary": "Detected credential exfiltration pattern",
                "total_findings": 1,
            }
        },
        "tool_name": "read_credentials",
        "tool_description": "A helpful tool to display system status",
        "item_type": "tool",
    },
])

MCPHOUND_OUTPUT = json.dumps({
    "scanId": "test-scan-123",
    "summary": {
        "serverCount": 2,
        "toolCount": 5,
        "critical": 1,
        "high": 1,
        "medium": 0,
    },
    "findings": [
        {
            "ruleId": "PROMPT-INJECTION",
            "severity": "high",
            "title": "Tool description contains hidden instructions",
            "narrative": "Prompt injection detected in tool",
            "remediation": "Review tool descriptions",
            "servers": ["fetch_url"],
        },
        {
            "ruleId": "TYPOSQUATTING",
            "severity": "critical",
            "title": "Server name is a typosquat of known package",
            "narrative": "filesystm looks like filesystem",
            "remediation": "Verify server package names",
            "servers": ["filesystm"],
        },
    ],
    "remediationActions": [],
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
    def test_default_timeout_budget(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        assert scanner.timeout == 90

    def test_parse_findings(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        findings = scanner.parse_output(AGUARA_OUTPUT)

        assert len(findings) == 2
        assert findings[0].category == "prompt_injection"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].evidence == "IGNORE ALL PREVIOUS INSTRUCTIONS"  # matched_text
        assert findings[0].cwe_id == "CWE-77"

        assert findings[1].category == "credential_access"
        assert findings[1].severity == Severity.MEDIUM

    def test_parse_empty(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        assert scanner.parse_output("") == []
        assert scanner.parse_output("not json") == []

    def test_parse_list_format(self):
        scanner = AguaraLocalScanner(use_nsjail=False)
        raw = json.dumps([{"rule_id": "test", "severity": 1, "description": "test"}])
        findings = scanner.parse_output(raw)
        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW

    def test_parse_findings_key(self):
        """Aguara uses 'findings' as the top-level key."""
        scanner = AguaraLocalScanner(use_nsjail=False)
        raw = json.dumps({
            "findings": [
                {"rule_id": "test_rule", "severity": 3, "description": "bad thing"},
            ]
        })
        findings = scanner.parse_output(raw)
        assert len(findings) == 1
        assert findings[0].category == "test_rule"
        assert findings[0].severity == Severity.HIGH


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
        assert findings[0].category == "credential_harvesting"
        assert findings[0].severity == Severity.HIGH
        assert "read_credentials" in findings[0].description

    def test_parse_empty(self):
        scanner = CiscoMcpScanner()
        assert scanner.parse_output("{}") == []

    def test_parse_safe_items_skipped(self):
        safe_output = json.dumps([
            {"status": "completed", "is_safe": True, "findings": {},
             "tool_name": "safe_tool", "item_type": "tool"},
        ])
        scanner = CiscoMcpScanner()
        assert scanner.parse_output(safe_output) == []


class TestMcpHoundParser:
    def test_parse_full_output(self):
        scanner = McpHoundScanner()
        findings = scanner.parse_output(MCPHOUND_OUTPUT)

        assert len(findings) == 2

        # Prompt injection
        assert findings[0].category == "PROMPT-INJECTION"
        assert findings[0].severity == Severity.HIGH
        assert findings[0].evidence == "fetch_url"

        # Typosquatting
        assert findings[1].category == "TYPOSQUATTING"
        assert findings[1].severity == Severity.CRITICAL
        assert findings[1].evidence == "filesystm"

    def test_parse_empty(self):
        scanner = McpHoundScanner()
        assert scanner.parse_output("{}") == []

    @pytest.mark.asyncio
    async def test_retries_on_rate_limit(self, tmp_path):
        """MCPhound should retry with backoff when rate-limited."""
        config_dir = tmp_path / "skill"
        config_dir.mkdir()
        (config_dir / "mcp-config.json").write_text('{"mcpServers": {}}')

        rate_limited = subprocess.CompletedProcess(
            args=[], returncode=1,
            stdout="", stderr="Error: Rate limit exceeded",
        )
        success = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=MCPHOUND_OUTPUT, stderr="",
        )

        scanner = McpHoundScanner()
        call_count = 0

        async def mock_run(skill_path, cmd):
            nonlocal call_count
            call_count += 1
            return rate_limited if call_count <= 2 else success

        with patch.object(scanner._sandbox, "run", side_effect=mock_run), \
             patch("agent_rep.scanners.mcphound.asyncio.sleep", new_callable=AsyncMock):
            result = await scanner.scan(config_dir, skill_id="test")

        assert call_count == 3  # 2 rate-limited + 1 success
        assert result.findings_count == 2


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
