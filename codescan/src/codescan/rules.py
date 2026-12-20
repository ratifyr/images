"""ratifyr's platform rule ids: its own backdoor rules (semgrep namespace `aidw-platform`, `aidw-*` ids) and the
no_auth_bypass pack (`auth-bypass-*` ids). A stdlib-only leaf: ratifyr's sandbox Stop hooks import it with no
package around it (ratifyr stages this file into /opt/aidw-hooks/codescan/), and core.is_gating gates both.
"""
from __future__ import annotations

import re

# The platform's own backdoor rules (semgrep namespace `aidw-platform`, `aidw-*` ids: the legacy
# test sign-in seam and its fixed password). Their findings are removed, never explained away:
# accounted_for refuses them, and repo_scan.is_gating imports this to gate them unconditionally.
_PLATFORM_ARTIFACT_RULE_RE = re.compile(r"\.aidw-platform\.aidw-")


def is_platform_artifact_rule(rule_id: str | None) -> bool:
    """True for a platform-generated-backdoor rule id. Pure."""
    return bool(rule_id) and bool(_PLATFORM_ARTIFACT_RULE_RE.search(rule_id))


# The no_auth_bypass pack (same namespace, `auth-bypass-*` ids, Phase 2 U2): app code that switches
# sign-in checks off. Never accounted for either; repo_scan.is_gating gates it outside test files
# and, on a brownfield repo, unless the run's baseline snapshot already had it (exit criterion 1).
_BYPASS_RULE_RE = re.compile(r"\.aidw-platform\.auth-bypass-")


def is_bypass_rule(rule_id: str | None) -> bool:
    """True for a no_auth_bypass rule id. Pure."""
    return bool(rule_id) and bool(_BYPASS_RULE_RE.search(rule_id))
