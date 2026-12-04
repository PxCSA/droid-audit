"""Parse AndroidManifest.xml into a structured model for the rule engine."""
from __future__ import annotations

from dataclasses import dataclass, field

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def _a(el, name):
    return el.get(f"{{{ANDROID_NS}}}{name}")


def _to_bool(value):
    if value is None:
        return None
    v = str(value).strip().lower()
    if v in ("true", "1", "0xffffffff", "-1"):
        return True
    if v in ("false", "0", "0x0"):
        return False
    return None


def _to_int(value):
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _normalize(name, package):
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


@dataclass
class IntentFilter:
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    data: list[dict] = field(default_factory=list)


@dataclass
class Component:
    kind: str
    name: str
    exported_explicit: bool | None
    exported: bool
    permission: str | None
    enabled: bool
    intent_filters: list[IntentFilter] = field(default_factory=list)
    authorities: str | None = None
    grant_uri_permissions: bool | None = None
    read_permission: str | None = None
    write_permission: str | None = None

    @property
    def exported_implicitly(self) -> bool:
        """Exported only because of defaults, not because the dev said so."""
        return self.exported and self.exported_explicit is None


@dataclass
class CustomPermission:
    name: str
    protection_level: str | None


@dataclass
class ManifestInfo:
    package: str
    min_sdk: int | None
    target_sdk: int | None
    # None = attribute not set (defaults differ per flag, rules must handle it)
    debuggable: bool | None
    allow_backup: bool | None
    uses_cleartext_traffic: bool | None
    network_security_config: str | None
    permissions: list[str] = field(default_factory=list)
    custom_permissions: list[CustomPermission] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)

    def exported_components(self) -> list[Component]:
        return [c for c in self.components if c.exported]


def _parse_filters(el):
    filters = []
    for f in el.findall("intent-filter"):
        data = []
        for d in f.findall("data"):
            entry = {}
            for key in ("scheme", "host", "path", "pathPrefix", "pathPattern", "mimeType"):
                val = _a(d, key)
                if val is not None:
                    entry[key] = val
            data.append(entry)
        filters.append(
            IntentFilter(
                actions=[_a(x, "name") for x in f.findall("action") if _a(x, "name")],
                categories=[_a(x, "name") for x in f.findall("category") if _a(x, "name")],
                data=data,
            )
        )
    return filters


def parse_manifest_root(root) -> ManifestInfo:
    """Build a ManifestInfo from an lxml <manifest> element."""
    package = root.get("package") or ""

    uses_sdk = root.find("uses-sdk")
    min_sdk = _to_int(_a(uses_sdk, "minSdkVersion")) if uses_sdk is not None else None
    target_sdk = _to_int(_a(uses_sdk, "targetSdkVersion")) if uses_sdk is not None else None

    permissions = []
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for el in root.findall(tag):
            name = _a(el, "name")
            if name and name not in permissions:
                permissions.append(name)

    custom = [
        CustomPermission(_a(el, "name"), _a(el, "protectionLevel"))
        for el in root.findall("permission")
        if _a(el, "name")
    ]

    app = root.find("application")
    info = ManifestInfo(
        package=package,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        debuggable=_to_bool(_a(app, "debuggable")) if app is not None else None,
        allow_backup=_to_bool(_a(app, "allowBackup")) if app is not None else None,
        uses_cleartext_traffic=_to_bool(_a(app, "usesCleartextTraffic")) if app is not None else None,
        network_security_config=_a(app, "networkSecurityConfig") if app is not None else None,
        permissions=sorted(permissions),
        custom_permissions=custom,
    )
    if app is None:
        return info

    provider_default_exported = target_sdk is not None and target_sdk < 17

    for tag in COMPONENT_TAGS:
        for el in app.findall(tag):
            filters = _parse_filters(el)
            explicit = _to_bool(_a(el, "exported"))
            if explicit is not None:
                exported = explicit
            elif tag == "provider":
                exported = provider_default_exported
            else:
                exported = bool(filters)
            enabled = _to_bool(_a(el, "enabled"))
            info.components.append(
                Component(
                    kind=tag,
                    name=_normalize(_a(el, "name"), package),
                    exported_explicit=explicit,
                    exported=exported,
                    permission=_a(el, "permission"),
                    enabled=True if enabled is None else enabled,
                    intent_filters=filters,
                    authorities=_a(el, "authorities") if tag == "provider" else None,
                    grant_uri_permissions=_to_bool(_a(el, "grantUriPermissions")) if tag == "provider" else None,
                    read_permission=_a(el, "readPermission") if tag == "provider" else None,
                    write_permission=_a(el, "writePermission") if tag == "provider" else None,
                )
            )
    return info


def parse_manifest(apk) -> ManifestInfo:
    """Parse the manifest of an Androguard APK object."""
    root = apk.get_android_manifest_xml()
    if hasattr(root, "getroot"):
        root = root.getroot()
    return parse_manifest_root(root)