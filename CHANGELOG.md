# Changelog

All notable changes to ActionCage are documented in this file.

## [0.1.0] - Unreleased

### Added

- Deterministic policy firewall for agent tool calls with allow, review, and deny decisions.
- Fail-closed evaluation with priority rules and deny-on-tie behavior.
- Glob matching for tool names and exact/regex matching for nested arguments.
- Auditable decision records that store hashes instead of raw arguments.
- Policy validation command for pre-commit and CI use.
- Automation-friendly exit codes: 0 allow, 3 review, 4 deny, 2 invalid input.
