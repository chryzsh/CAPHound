from caphound.policy import parse_policy

R1 = "00000000-0000-0000-0000-0000000000r1".replace("r1", "01")
R2 = R1[:-2] + "02"
SP1 = R1[:-2] + "03"


def test_role_keys_all_land_in_roles():
    for key in ("Roles", "DirectoryRoles", "RoleTemplateIds"):
        refs = parse_policy({"Conditions": {"Users": {"Include": [{key: [R1]}],
                                                      "Exclude": [{key: [R2]}]}}})
        assert refs.include_roles == {R1}
        assert refs.exclude_roles == {R2}


def test_missing_user_include_means_all_users():
    assert parse_policy({"Conditions": {}}).include_all_users is True


def test_special_values_are_not_ids():
    refs = parse_policy({"Conditions": {
        "Users": {"Include": [{"Users": ["All"]}], "Exclude": [{"Users": ["GuestsOrExternalUsers"]}]},
        "Applications": {"Include": [{"Applications": ["Office365", "MicrosoftAdminPortals"]}]},
        "Locations": {"Include": [{"Locations": ["All"]}], "Exclude": [{"Locations": ["AllTrusted"]}]},
    }})
    assert refs.include_users == set() and refs.exclude_users == set()
    assert refs.include_apps == set() and refs.exclude_locations == set()
    assert refs.include_all_users is True
    assert set(refs.special_values) == {
        "include_users:All", "exclude_users:GuestsOrExternalUsers",
        "include_apps:Office365", "include_apps:MicrosoftAdminPortals",
        "include_locations:All", "exclude_locations:AllTrusted"}


def test_guest_block_is_special_value():
    refs = parse_policy({"Conditions": {"Users": {
        "Include": [{"Groups": ["g1"]}],
        "Exclude": [{"GuestsOrExternalUsers": {"GuestOrExternalUserTypes": 2}}]}}})
    assert "exclude_users:GuestsOrExternalUsers" in refs.special_values


def test_controls_state_and_conditions():
    refs = parse_policy({
        "State": "EnabledForReportingButNotEnforced",
        "Conditions": {
            "Applications": {"Include": [{"Applications": ["All"]}]},
            "ServicePrincipals": {"Include": [{"ServicePrincipals": [SP1]}]},
            "ClientTypes": {"Include": [{"ClientTypes": ["Browser", "Native"]}],
                            "Exclude": [{"ClientTypes": ["EasSupported"]}]},
            "DevicePlatforms": {"Include": [{"DevicePlatforms": ["Android"]}]},
        },
        "Controls": [{"Control": ["Mfa"], "SessionControls": ["AppEnforced"]}],
        "SessionControls": ["SignInFrequency"],
    })
    assert refs.state == "report-only"
    assert refs.include_all_apps is True
    assert refs.include_sps == {SP1}
    assert refs.grant_controls == ["Mfa"]
    assert refs.session_controls == ["AppEnforced", "SignInFrequency"]
    assert refs.client_types == ["Browser", "Native"] and refs.platforms == ["Android"]
    assert refs.client_types_exclude == ["EasSupported"]
    assert refs.platforms_exclude == []


def test_device_platforms_include_and_exclude():
    refs = parse_policy({"Conditions": {"DevicePlatforms": {
        "Include": [{"DevicePlatforms": ["All"]}],
        "Exclude": [{"DevicePlatforms": ["Android", "iOS"]}]}}})
    assert refs.platforms == ["All"]
    assert refs.platforms_exclude == ["Android", "iOS"]


def test_graph_style_platforms_key_is_a_fallback():
    refs = parse_policy({"Conditions": {"Platforms": {
        "Include": [{"Platforms": ["All"]}], "Exclude": [{"Platforms": ["Linux"]}]}}})
    assert refs.platforms == ["All"] and refs.platforms_exclude == ["Linux"]
    # roadrecon's key wins when both are present.
    both = parse_policy({"Conditions": {
        "Platforms": {"Include": [{"Platforms": ["Linux"]}]},
        "DevicePlatforms": {"Include": [{"DevicePlatforms": ["Windows"]}]}}})
    assert both.platforms == ["Windows"] and both.platforms_exclude == []


def test_state_mapping():
    assert parse_policy({"State": "Enabled"}).state == "on"
    assert parse_policy({"State": "Disabled"}).state == "off"


def test_roadrecon_reporting_state_is_report_only():
    assert parse_policy({"State": "Reporting"}).state == "report-only"
    assert parse_policy({"State": "EnabledForReportingButNotEnforced"}).state == "report-only"


def test_workload_policy_does_not_cover_all_users():
    refs = parse_policy({"Conditions": {"ServicePrincipals": {"Include": [{"ServicePrincipals": [SP1]}]}}})
    assert refs.include_all_users is False


TOU_ID = "44444444-0000-0000-0000-000000000001"
STRENGTH = "00000000-0000-0000-0000-000000000004"


def _mfa(controls):
    return parse_policy({"Controls": controls})


def test_requires_mfa_for_mfa_controls_and_auth_strength():
    assert _mfa([{"Control": ["Mfa"]}]).requires_mfa is True
    assert _mfa([{"Control": ["MfaAndChangePassword"]}]).requires_mfa is True
    assert _mfa([{"Control": ["Mfa"]}, {"Control": ["RequireCompliantDevice"]}]).requires_mfa is True
    refs = _mfa([{"AuthStrengthIds": [STRENGTH]}])
    assert refs.requires_mfa is True
    assert refs.auth_strength_ids == [STRENGTH]
    assert refs.grant_controls == []


def test_requires_mfa_false_without_mfa():
    assert _mfa([{"Control": ["Block"]}]).requires_mfa is False
    assert _mfa([{"Control": ["RequireCompliantDevice", "RequireDomainJoinedDevice"]}]).requires_mfa is False
    # A terms of use control shows up as a GUID in the Control list.
    assert _mfa([{"Control": [TOU_ID]}]).requires_mfa is False
    assert _mfa([]).requires_mfa is False


def test_mfa_as_one_alternative_is_not_required():
    # Options in one block are alternatives, so the user can pick the device.
    assert _mfa([{"Control": ["Mfa", "RequireCompliantDevice"]}]).requires_mfa is False


def _scoped(conditions):
    return parse_policy({"State": "Enabled", "Conditions": conditions, "Controls": [{"Control": ["Mfa"]}]})


def test_narrow_policies_do_not_require_mfa():
    action = _scoped({"Applications": {"Include": [{"Acrs": ["urn:user:registersecurityinfo"]}]}})
    assert action.user_actions == ["urn:user:registersecurityinfo"] and action.auth_contexts == []
    context = _scoped({"Applications": {"Include": [{"Acrs": ["c1"]}]}})
    assert context.auth_contexts == ["c1"] and context.user_actions == []
    signin = _scoped({"SignInRisks": {"Include": [{"SignInRisks": ["High", "Medium"]}]}})
    assert signin.signin_risks == ["High", "Medium"]
    user = _scoped({"UserRisks": {"Include": [{"UserRisks": ["High"]}]}})
    assert user.user_risks == ["High"]
    for refs in (action, context, signin, user):
        assert refs.grant_controls == ["Mfa"]
        assert refs.requires_mfa is False


def test_device_filter_is_exported_and_keeps_requires_mfa():
    by_filter = _scoped({"Devices": {"Filter": {"Mode": "exclude", "Rule": "device.isCompliant -eq True"}}})
    by_block = _scoped({"Devices": {"Include": [{"DeviceRule": "device.trustType -eq \"ServerAD\""}]}})
    assert by_filter.has_device_filter is True and by_block.has_device_filter is True
    # The filter mode is kept: an explicit exclude filter, and a rule in Include as include.
    assert by_filter.device_filter_mode == "exclude"
    assert by_block.device_filter_mode == "include"
    # roadrecon's exclude form: Include holds "All" and the rule is in Exclude.
    by_exclude_block = _scoped({"Devices": {
        "Include": [{"DeviceRule": "All"}],
        "Exclude": [{"DeviceRule": "device.displayName -startsWith \"CONTOSO-PAW\""}]}})
    assert by_exclude_block.has_device_filter is True
    assert by_exclude_block.device_filter_mode == "exclude"
    assert by_exclude_block.requires_mfa is True
    # "All" alone is every device, so there is no filter.
    all_devices = _scoped({"Devices": {"Include": [{"DeviceRule": "All"}]}})
    assert all_devices.has_device_filter is False and all_devices.device_filter_mode == ""
    assert by_filter.requires_mfa is True
    plain = _scoped({})
    assert plain.has_device_filter is False and plain.device_filter_mode == ""
    assert plain.requires_mfa is True
    assert plain.user_actions == plain.auth_contexts == plain.signin_risks == plain.user_risks == []
