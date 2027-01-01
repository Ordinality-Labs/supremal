# Forge specifications

- [Requirements](requirements.md): what Supremal must do, how to verify it, and which phase owns it.
- [Design](design.md): architecture, data, behavior, and interfaces.
- [Threat model](threat-model.md): assets, trust boundaries, protections, evidence, and security approval gates.
- [Evidence](evidence.md): the Ordinality replay and what it showed about landing time.
- [Baseline](baseline.md): the pre-fix time-to-verified-landing baseline and Design section 19 status (ORD-7).
- [Local file integrity](file-integrity.md): verified full and range reads, corruption handling and verification (ORD-63).

See also [Forgejo and Gitea](forgejo-gitea.md), [Azure DevOps](azure-devops.md),
[merge gate setup](merge-gate.md), [sandboxed checks](sandbox.md), and [export bundle format](export-format.md).

[Workbench snapshot redaction](ui-redaction.md) covers sanitized UI JSON and HTTP output boundaries (ORD-48).

See [runner result reporting](runner-reporting.md) for host setup and retry instructions.
