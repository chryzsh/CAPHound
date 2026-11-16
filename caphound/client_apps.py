"""Map the client app types of a CA policy to the four Graph client app groups.

roadrecon stores Entra's internal names in Conditions.ClientTypes (Browser,
Native, EasSupported, LegacyImap, ...). Graph and the portal use four groups,
and every sign-in falls in one of them. A policy that lists all four catches
every sign-in, the same as a policy with no client app condition.

The mapping follows client_apps.py in CAPSlock
(https://github.com/rbnroot/CAPSlock) by Lee Robinson, GPL-3.0-or-later.
"""

GRAPH_CLIENT_APPS = (
    "browser",
    "mobileAppsAndDesktopClients",
    "exchangeActiveSync",
    "other",
)

INTERNAL_CLIENT_TYPES = {
    "browser": ("Browser",),
    "mobileAppsAndDesktopClients": ("Native",),
    "exchangeActiveSync": ("EasSupported", "EasUnsupported"),
    "other": ("LegacyImap", "LegacyMapi", "LegacyOffice", "LegacyPop", "LegacySmtp", "OtherLegacy"),
}

# Lowercased stored value -> (Graph group, internal names it covers).
_ALIASES = {"all": ("all", ())}
for _graph, _internal in INTERNAL_CLIENT_TYPES.items():
    _ALIASES[_graph.lower()] = (_graph, _internal)
    for _name in _internal:
        _ALIASES[_name.lower()] = (_graph, (_name,))


def _covered(values) -> tuple:
    """Map stored values to ({Graph group: internal names covered}, has_all, unknown values)."""
    covered, has_all, unknown = {}, False, []
    for value in values or []:
        text = str(value).strip() if value is not None else ""
        if not text:
            continue
        hit = _ALIASES.get(text.lower())
        if hit is None:
            unknown.append(text)
        elif hit[0] == "all":
            has_all = True
        else:
            covered.setdefault(hit[0], set()).update(hit[1])
    return covered, has_all, unknown


def uncovered_client_groups(include, exclude=()) -> list:
    """The Graph client app groups the policy does not fully cover.

    include and exclude are the stored client type values. An empty include
    list, or one that holds "all", means every client app. A group is covered
    when every internal name in it is included and none is excluded. A group
    with only some of its names (LegacySmtp without LegacyImap, say) is not
    covered, because a sign-in with one of the other names gets past the
    policy. An exclude value that is not recognized makes no group uncovered.
    """
    inc, inc_all, _ = _covered(include)
    exc, exc_all, _ = _covered(exclude)
    if exc_all:
        return list(GRAPH_CLIENT_APPS)
    everything = inc_all or not any(str(v).strip() for v in include or [] if v is not None)
    out = []
    for group in GRAPH_CLIENT_APPS:
        names = set(INTERNAL_CLIENT_TYPES[group])
        included = names if everything else inc.get(group, set())
        if (included - exc.get(group, set())) != names:
            out.append(group)
    return out
