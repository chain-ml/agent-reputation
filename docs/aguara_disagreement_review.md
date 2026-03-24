# Aguara Disagreement Review

Date: 2026-03-24

This note highlights skills where the latest `aguara` result is `MEDIUM` or lower, but other scanners still show stronger concern. It is based on the latest scan per `skill_id` and `scanner_name` in Postgres.

## Takeaway

The useful conclusion is simple:

- `aguara MEDIUM` is often weaker than the strongest multi-scanner consensus
- the best disagreement examples are cases where `aguara` stays `LOW` or `MEDIUM` while other scanners still show `HIGH` or `CRITICAL`
- some rows with no `aguara` result are just coverage gaps, so they should not be treated as clean

## Stronger Current Disagreement Cases

These are the better examples for review: `aguara` stayed materially weaker than the strongest multi-scanner concern.

| Skill | Aguara | Other scanner signal |
| --- | --- | --- |
| `skills_sh:browser-use/browser-use/browser-use` | `LOW(1)` | `clawsecure:HIGH(1)`, `skills_sh_gen:HIGH(6)`, `skills_sh_snyk:HIGH(2)` |
| `skills_sh:napoleond/clawdirect/clawdirect` | `LOW(4)` | `skills_sh_gen:HIGH(4)`, `skills_sh_snyk:HIGH(1)` |
| `skills_sh:boristane/agent-skills/logging-best-practices` | `MEDIUM(2)` | `skills_sh_gen:CRITICAL(1)`, `skills_sh_socket:HIGH(2)` |

## Aguara MEDIUM Cases

These are much less compelling as disagreement examples. In the current data, `aguara = MEDIUM` usually does **not** correspond to other scanners showing stronger `HIGH` or `CRITICAL` concern. Most of these are `LOW`, `MEDIUM`, or `CLEAN` elsewhere.

That suggests `aguara` is contributing noise in this bucket more than unique signal.

| Skill | Aguara | Other scanner signal |
| --- | --- | --- |
| `skills_sh:affaan-m/everything-claude-code/backend-patterns` | `MEDIUM(1)` | `cisco-skill-scanner:LOW(1)`, `skills_sh_snyk:MEDIUM(1)`, others `CLEAN` |
| `skills_sh:affaan-m/everything-claude-code/security-review` | `MEDIUM(2)` | `cisco-skill-scanner:LOW(1)`, `skills_sh_snyk:MEDIUM(1)`, others `CLEAN` |
| `clawhub:ui-ux-pro-max@0.1.0` | `MEDIUM(8)` | `cisco-skill-scanner:MEDIUM(4)`, others `CLEAN` |
| `clawhub:skill-vetter@1.0.0` | `MEDIUM(2)` | `cisco-skill-scanner:LOW(2)`, others `CLEAN` |
| `clawhub:ppt-generator@1.0.0` | `MEDIUM(1)` | `cisco-skill-scanner:LOW(2)`, others `CLEAN` |

## Recommendation

For early review and ranking work:

- do not over-weight standalone `aguara MEDIUM` findings
- prioritize the "Stronger Current Disagreement Cases" above for reviewer inspection and for demonstrating why a combined scanner approach is more useful than any single scanner

Footnote: some `aguara` gaps were just incomplete scan coverage on suspicious skills. That is worth fixing operationally, but it is not the main analytical point here.

## Related Outputs

- [sus_skills_sh.json](/Users/ronbodkin/Documents/agentReputation2026/codex/sus_skills_sh.json)
- [sus_clawhub.json](/Users/ronbodkin/Documents/agentReputation2026/codex/sus_clawhub.json)
- [skills_sh_signal_report.json](/Users/ronbodkin/Documents/agentReputation2026/codex/skills_sh_signal_report.json)
