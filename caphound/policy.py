"""Turn one CA policy detail document into include and exclude references."""
import re
from dataclasses import dataclass, field

GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
ROLE_KEYS = ("Roles", "DirectoryRoles", "RoleTemplateIds")
# roadrecon stores report-only as "Reporting". Graph API uses the long name.
STATES = {"Enabled": "on", "Disabled": "off", "Reporting": "report-only",
          "EnabledForReportingButNotEnforced": "report-only"}
MFA_CONTROLS = {"Mfa", "MfaAndChangePassword"}
USER_ACTION_PREFIX = "urn:user:"


@dataclass
class PolicyRefs:
    include_users: set = field(default_factory=set)
    include_groups: set = field(default_factory=set)
    include_roles: set = field(default_factory=set)
    include_sps: set = field(default_factory=set)
    include_apps: set = field(default_factory=set)
    include_locations: set = field(default_factory=set)
    exclude_users: set = field(default_factory=set)
    exclude_groups: set = field(default_factory=set)
    exclude_roles: set = field(default_factory=set)
    exclude_sps: set = field(default_factory=set)
    exclude_apps: set = field(default_factory=set)
    exclude_locations: set = field(default_factory=set)
    include_all_users: bool = False
    include_all_apps: bool = False
    special_values: list = field(default_factory=list)
    grant_controls: list = field(default_factory=list)
    session_controls: list = field(default_factory=list)
    state: str = "unknown"
    platforms: list = field(default_factory=list)
    platforms_exclude: list = field(default_factory=list)
    client_types: list = field(default_factory=list)
    client_types_exclude: list = field(default_factory=list)
    auth_strength_ids: list = field(default_factory=list)
    user_actions: list = field(default_factory=list)
    auth_contexts: list = field(default_factory=list)
    signin_risks: list = field(default_factory=list)
    user_risks: list = field(default_factory=list)
    has_device_filter: bool = False
    device_filter_mode: str = ""  # "include", "exclude", or "" when there is no filter
    requires_mfa: bool = False


def _blocks(cond: dict, name: str, side: str) -> list:
    return ((cond.get(name) or {}).get(side)) or []


def _add(refs: PolicyRefs, side: str, target: str, values, label: str) -> None:
    """Put GUIDs in the reference set. Record anything else as a special value."""
    for v in values or []:
        if isinstance(v, str) and GUID.match(v):
            getattr(refs, f"{side}_{target}").add(v)
        else:
            refs.special_values.append(f"{side}_{label}:{v}")


def _values(blocks: list, key: str) -> list:
    return [v for blk in blocks for v in (blk.get(key) or [])]


def _platforms(cond: dict, side: str) -> list:
    """Device platforms on one side ("Include" or "Exclude").

    roadrecon stores them as DevicePlatforms.<side>[].DevicePlatforms, with the
    values All, Android, iOS, Windows, macOS, Linux and WindowsPhone. Like
    CAPSlock, fall back to the Graph-style Platforms key when that one is absent.
    """
    name = "DevicePlatforms" if cond.get("DevicePlatforms") else "Platforms"
    return [v for blk in _blocks(cond, name, side)
            for v in (blk.get("DevicePlatforms") or blk.get("Platforms") or [])]


def _device_rules(devices: dict, side: str) -> list:
    """The filter rules on one side. "All" is a placeholder for every device, not a rule."""
    rules = [(blk.get("DeviceRule") or "").strip() for blk in devices.get(side) or []]
    return [r for r in rules if r and r.lower() != "all"]


def _device_filter(cond: dict) -> tuple:
    """(has_filter, mode). mode is "include", "exclude", or "".

    A Devices.Filter carries an explicit Mode. roadrecon stores the filter as
    DeviceRule blocks instead, and the side that holds the rule gives the mode:

    - Include[].DeviceRule = <rule>: only matching devices, include-mode.
    - Include[].DeviceRule = "All" with Exclude[].DeviceRule = <rule>: every
      device except matching ones, exclude-mode.
    """
    devices = cond.get("Devices") or {}
    flt = devices.get("Filter") or {}
    if (flt.get("Rule") or "").strip():
        mode = (flt.get("Mode") or "").strip().lower()
        return True, (mode if mode in ("include", "exclude") else "include")
    if _device_rules(devices, "Include"):
        return True, "include"
    if _device_rules(devices, "Exclude"):
        return True, "exclude"
    return False, ""


def parse_policy(detail: dict) -> PolicyRefs:
    refs = PolicyRefs()
    cond = detail.get("Conditions") or {}
    refs.state = STATES.get(detail.get("State"), str(detail.get("State") or "unknown"))

    for side in ("include", "exclude"):
        blocks = _blocks(cond, "Users", side.capitalize())
        _add(refs, side, "users", _values(blocks, "Users"), "users")
        _add(refs, side, "groups", _values(blocks, "Groups"), "users")
        for blk in blocks:
            for key in ROLE_KEYS:
                if blk.get(key):
                    _add(refs, side, "roles", blk[key], "users")
                    break
            if blk.get("GuestsOrExternalUsers"):
                refs.special_values.append(f"{side}_users:GuestsOrExternalUsers")

        sp_blocks = _blocks(cond, "ServicePrincipals", side.capitalize())
        _add(refs, side, "sps", _values(sp_blocks, "ServicePrincipals"), "sps")
        app_blocks = _blocks(cond, "Applications", side.capitalize())
        _add(refs, side, "apps", _values(app_blocks, "Applications"), "apps")
        loc_blocks = _blocks(cond, "Locations", side.capitalize())
        _add(refs, side, "locations", _values(loc_blocks, "Locations"), "locations")

    # CAPSlock treats a policy without a user include block as covering all users,
    # unless the policy targets workload identities instead.
    has_user_include = bool(_blocks(cond, "Users", "Include"))
    targets_sps = bool(_blocks(cond, "ServicePrincipals", "Include"))
    refs.include_all_users = ((not has_user_include and not targets_sps)
                              or "include_users:All" in refs.special_values)
    refs.include_all_apps = "include_apps:All" in refs.special_values
    refs.special_values = list(dict.fromkeys(refs.special_values))

    # The Acrs list holds user actions (urn:user:registersecurityinfo) and
    # authentication contexts (c1, c2, ...). Such a policy targets no cloud app.
    acrs = _values(_blocks(cond, "Applications", "Include"), "Acrs")
    refs.user_actions = [a for a in acrs if str(a).lower().startswith(USER_ACTION_PREFIX)]
    refs.auth_contexts = [a for a in acrs if a not in refs.user_actions]
    refs.signin_risks = _values(_blocks(cond, "SignInRisks", "Include"), "SignInRisks")
    refs.user_risks = _values(_blocks(cond, "UserRisks", "Include"), "UserRisks")
    refs.has_device_filter, refs.device_filter_mode = _device_filter(cond)
    # A policy for a user action, an authentication context or a risk level
    # applies to few sign-ins, so its MFA control is not a general MFA requirement.
    narrow = bool(acrs or refs.signin_risks or refs.user_risks)

    for blk in detail.get("Controls") or []:
        controls = blk.get("Control") or []
        strengths = blk.get("AuthStrengthIds") or []
        refs.grant_controls += controls
        refs.auth_strength_ids += strengths
        refs.session_controls += blk.get("SessionControls") or []
        # The options inside one block are alternatives (require one of).
        # Separate blocks must all be met. MFA is required when some block
        # offers only MFA options.
        if (controls or strengths) and all(c in MFA_CONTROLS for c in controls) and not narrow:
            refs.requires_mfa = True
    refs.session_controls += detail.get("SessionControls") or []
    refs.platforms = _platforms(cond, "Include")
    refs.platforms_exclude = _platforms(cond, "Exclude")
    # roadrecon keeps Entra's internal client type names (Browser, Native,
    # EasSupported, LegacyImap, ...). client_apps.py maps them to Graph groups.
    refs.client_types = _values(_blocks(cond, "ClientTypes", "Include"), "ClientTypes")
    refs.client_types_exclude = _values(_blocks(cond, "ClientTypes", "Exclude"), "ClientTypes")
    return refs
