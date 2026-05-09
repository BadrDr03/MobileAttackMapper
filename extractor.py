from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Set

# Androguard import paths differ across major versions.
try:  # androguard >= 4
    from androguard.core.apk import APK  # type: ignore
except Exception:  # androguard 3.x fallback
    from androguard.core.bytecodes.apk import APK  # type: ignore

# Reduce Androguard's default verbosity (it can be very noisy in CLI/UI runs).
try:
    from loguru import logger  # type: ignore

    logger.remove()
except Exception:
    pass

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID = f"{{{ANDROID_NS}}}"


@dataclass(frozen=True)
class Component:
    type: str  # activity | service | receiver
    name: str
    exported: bool
    exported_reason: str
    permission: Optional[str]
    intent_filters: List[Dict[str, Any]]


def _ns_attr(attr: str) -> str:
    return f"{ANDROID}{attr}"


def _truthy_android_bool(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    v = value.strip().lower()
    if v == "true":
        return True
    if v == "false":
        return False
    return None


def _resolve_component_name(package: str, raw_name: str) -> str:
    raw_name = (raw_name or "").strip()
    if not raw_name:
        return raw_name
    if raw_name.startswith("."):
        return f"{package}{raw_name}"
    if "." in raw_name:
        return raw_name
    return f"{package}.{raw_name}"


def _parse_intent_filter(if_elem: Any) -> Dict[str, Any]:
    actions = []
    categories = []
    data = []
    for child in list(if_elem):
        tag = getattr(child, "tag", "")
        if tag.endswith("action"):
            name = child.get(_ns_attr("name"))
            if name:
                actions.append(name)
        elif tag.endswith("category"):
            name = child.get(_ns_attr("name"))
            if name:
                categories.append(name)
        elif tag.endswith("data"):
            entry: Dict[str, Any] = {}
            for k in [
                "scheme",
                "host",
                "port",
                "path",
                "pathPrefix",
                "pathPattern",
                "mimeType",
            ]:
                v = child.get(_ns_attr(k))
                if v:
                    entry[k] = v
            if entry:
                data.append(entry)
    return {"actions": actions, "categories": categories, "data": data}


def _extract_components_from_manifest(app: APK) -> Tuple[str, Any, List[Component], List[str]]:
    package = app.get_package() or ""
    permissions = list(app.get_permissions() or [])

    manifest = app.get_android_manifest_xml()
    if manifest is None:
        raise ValueError("Unable to read AndroidManifest.xml from APK (manifest XML is None).")

    application = None
    for elem in manifest.iter():
        if getattr(elem, "tag", "").endswith("application"):
            application = elem
            break
    if application is None:
        raise ValueError("AndroidManifest.xml missing <application> element.")

    components: List[Component] = []
    for ctype in ("activity", "service", "receiver"):
        for comp in application.findall(ctype):
            raw_name = comp.get(_ns_attr("name"))
            if not raw_name:
                continue

            name = _resolve_component_name(package, raw_name)
            explicit_exported = _truthy_android_bool(comp.get(_ns_attr("exported")))
            permission = comp.get(_ns_attr("permission"))

            intent_filters = [_parse_intent_filter(x) for x in comp.findall("intent-filter")]
            has_intent_filter = any(
                (f.get("actions") or f.get("categories") or f.get("data")) for f in intent_filters
            )

            if explicit_exported is True:
                exported = True
                exported_reason = "android:exported=true"
            elif explicit_exported is False:
                exported = False
                exported_reason = "android:exported=false"
            else:
                # Legacy effective behavior (pre-Android 12 enforcement) is "exported if any intent-filter".
                exported = bool(has_intent_filter)
                exported_reason = "implicit: intent-filter present" if exported else "implicit: no intent-filter"

            components.append(
                Component(
                    type=ctype,
                    name=name,
                    exported=exported,
                    exported_reason=exported_reason,
                    permission=permission,
                    intent_filters=intent_filters,
                )
            )

    return package, application, components, permissions


def _detect_critical_manifest_risks(application: Any) -> List[Dict[str, Any]]:
    risks: List[Dict[str, Any]] = []

    allow_backup = _truthy_android_bool(application.get(_ns_attr("allowBackup")))
    if allow_backup is True:
        risks.append(
            {
                "id": "ALLOW_BACKUP_TRUE",
                "severity": "HIGH",
                "title": "android:allowBackup is enabled",
                "evidence": "application android:allowBackup=\"true\"",
                "why_it_matters": "Enables ADB backup/restore paths on some devices/configs and increases data exfiltration risk if backups are not properly protected.",
            }
        )

    debuggable = _truthy_android_bool(application.get(_ns_attr("debuggable")))
    if debuggable is True:
        risks.append(
            {
                "id": "DEBUGGABLE_TRUE",
                "severity": "CRITICAL",
                "title": "android:debuggable is enabled",
                "evidence": "application android:debuggable=\"true\"",
                "why_it_matters": "Debuggable builds increase the risk of runtime tampering, debugging, and abuse of internal behavior. This should never ship in production.",
            }
        )

    # FileProvider checks (common high-impact misconfigs)
    for provider in application.findall("provider"):
        raw_name = provider.get(_ns_attr("name")) or ""
        name = raw_name.strip()
        if not name:
            continue

        is_file_provider = "FileProvider" in name or name.endswith(".FileProvider")
        if not is_file_provider:
            continue

        exported = _truthy_android_bool(provider.get(_ns_attr("exported")))
        grant = _truthy_android_bool(provider.get(_ns_attr("grantUriPermissions")))
        authorities = provider.get(_ns_attr("authorities"))

        has_paths_meta = False
        for md in provider.findall("meta-data"):
            md_name = md.get(_ns_attr("name"))
            if md_name in ("android.support.FILE_PROVIDER_PATHS", "androidx.core.FILE_PROVIDER_PATHS"):
                has_paths_meta = True
                break

        if exported is True:
            risks.append(
                {
                    "id": "FILEPROVIDER_EXPORTED",
                    "severity": "CRITICAL",
                    "title": "FileProvider is exported",
                    "evidence": f"provider {name} android:exported=\"true\"",
                    "component": name,
                    "details": {"authorities": authorities, "grantUriPermissions": grant},
                    "why_it_matters": "An exported FileProvider can allow other apps to interact with content URIs and potentially access internal files depending on path configuration.",
                }
            )

        if grant is not True:
            risks.append(
                {
                    "id": "FILEPROVIDER_GRANT_URI_PERMS_MISSING",
                    "severity": "MEDIUM",
                    "title": "FileProvider without grantUriPermissions=true",
                    "evidence": f"provider {name} android:grantUriPermissions is not true",
                    "component": name,
                    "details": {"authorities": authorities, "exported": exported},
                    "why_it_matters": "Missing grantUriPermissions often indicates incorrect or risky sharing behavior; review intent-based URI grants and provider usage.",
                }
            )

        if not has_paths_meta:
            risks.append(
                {
                    "id": "FILEPROVIDER_PATHS_MISSING",
                    "severity": "HIGH",
                    "title": "FileProvider missing FILE_PROVIDER_PATHS meta-data",
                    "evidence": f"provider {name} has no android.support.FILE_PROVIDER_PATHS meta-data",
                    "component": name,
                    "details": {"authorities": authorities, "exported": exported},
                    "why_it_matters": "A misconfigured FileProvider may fall back to unsafe or non-functional behavior; auditors should verify path configuration and ensure it is least-privileged.",
                }
            )

    return risks


# Human-readable permission intelligence for auditors (declared permissions only).
PERMISSION_CATEGORY_DEFS: List[Dict[str, Any]] = [
    {
        "id": "critical_privacy",
        "title": "Critical Privacy Risks",
        "overview": "Highly sensitive personal data: microphone, camera, messaging, contacts, and identifiers. Abuse can lead to surveillance, fraud, or credential theft.",
        "entries": {
            "android.permission.READ_SMS": "Read SMS/MMS content; high impact for OTP and 2FA interception.",
            "android.permission.RECEIVE_SMS": "Receive SMS; can enable OTP theft or premium-SMS abuse.",
            "android.permission.SEND_SMS": "Send SMS; billing fraud and social engineering risk.",
            "android.permission.RECEIVE_MMS": "Receive MMS; expands message attack surface.",
            "android.permission.READ_CONTACTS": "Read address book; phishing and identity correlation.",
            "android.permission.WRITE_CONTACTS": "Modify contacts; Trojan or social engineering payloads.",
            "android.permission.GET_ACCOUNTS": "Enumerate accounts on device; aids targeted attacks.",
            "android.permission.READ_CALL_LOG": "Read call history; privacy and behavior profiling.",
            "android.permission.WRITE_CALL_LOG": "Alter call logs; can hide abuse or fabricate records.",
            "android.permission.RECORD_AUDIO": "Record from microphone; eavesdropping and sensitive meeting capture.",
            "android.permission.CAMERA": "Access camera; physical environment and document capture.",
            "android.permission.READ_PHONE_STATE": "Device/line identifiers; tracking and fraud risk.",
            "android.permission.READ_PHONE_NUMBERS": "Read phone numbers; identity exposure.",
            "android.permission.ANSWER_PHONE_CALLS": "Control call flow; social engineering enabler.",
            "android.permission.READ_CALENDAR": "Calendar events; meeting and location inference.",
            "android.permission.WRITE_CALENDAR": "Alter calendar; phishing appointments or denial.",
            "android.permission.BODY_SENSORS": "Body sensor data; health privacy exposure.",
            "android.permission.ACTIVITY_RECOGNITION": "Physical activity inference; tracking risk.",
        },
    },
    {
        "id": "location",
        "title": "Location & Movement",
        "overview": "Precise or coarse location expands physical tracking and geo-targeted attacks.",
        "entries": {
            "android.permission.ACCESS_FINE_LOCATION": "GPS-level location; high precision tracking.",
            "android.permission.ACCESS_COARSE_LOCATION": "Network-based location; still useful for profiling.",
            "android.permission.ACCESS_BACKGROUND_LOCATION": "Location when app is background; persistent tracking risk.",
        },
    },
    {
        "id": "storage",
        "title": "Storage & Files",
        "overview": "Broad file access increases data exfiltration and tampering with app or user data.",
        "entries": {
            "android.permission.READ_EXTERNAL_STORAGE": "Read shared/external storage; media and file leakage.",
            "android.permission.WRITE_EXTERNAL_STORAGE": "Write external storage; malware staging or data destruction.",
            "android.permission.MANAGE_EXTERNAL_STORAGE": "All-files access (scoped storage bypass); critical data exposure.",
        },
    },
    {
        "id": "dangerous_system",
        "title": "Dangerous / System Surface",
        "overview": "Permissions that expand install surface, overlay, or accessibility—common in malware and persistence.",
        "entries": {
            "android.permission.REQUEST_INSTALL_PACKAGES": "Request install of other packages; supply-chain and sideload risk.",
            "android.permission.SYSTEM_ALERT_WINDOW": "Draw over other apps; phishing overlays and UI redress.",
            "android.permission.BIND_ACCESSIBILITY_SERVICE": "Accessibility service binding; powerful automation and credential theft vector.",
            "android.permission.WRITE_SETTINGS": "Modify system settings; potential security degradation.",
            "android.permission.REBOOT": "Reboot device; availability and anti-forensics concern.",
            "android.permission.KILL_BACKGROUND_PROCESSES": "Kill other processes; stability and evasion concerns.",
        },
    },
]


def _categorize_declared_permissions(declared: List[str]) -> Dict[str, Any]:
    declared_set: Set[str] = set(declared or [])
    matched: Set[str] = set()
    categories_out: List[Dict[str, Any]] = []

    for cat in PERMISSION_CATEGORY_DEFS:
        perms_out: List[Dict[str, str]] = []
        for perm, expl in cat["entries"].items():
            if perm in declared_set:
                perms_out.append({"permission": perm, "explanation": expl})
                matched.add(perm)
        categories_out.append(
            {
                "id": cat["id"],
                "title": cat["title"],
                "overview": cat["overview"],
                "permissions": sorted(perms_out, key=lambda x: x["permission"]),
            }
        )

    uncategorized = sorted(declared_set - matched)
    return {"categories": categories_out, "uncategorized": uncategorized}


def _adb_start_activity_command(package: str, activity_class: str) -> str:
    """Explicit component launch; use on emulator/device with app installed."""
    pkg = (package or "").strip()
    cls = (activity_class or "").strip()
    if not pkg or not cls:
        return ""
    return f"adb shell am start -n {pkg}/{cls}"


def _entry_point_risk_level(permission: Optional[str]) -> str:
    """Manifest-level heuristic: no component-level permission ⇒ higher reachable risk."""
    return "HIGH" if not permission else "MEDIUM"


def build_mermaid_graph(entry_points: List[Dict[str, Any]]) -> str:
    """Mermaid LR graph: exported component → intent-filters → actions/categories."""
    lines = ["graph LR"]
    for ep in entry_points:
        comp = ep.get("name") or "UnknownComponent"
        ctype = (ep.get("type") or "component").upper()
        comp_id = "C_" + str(abs(hash(f"{ctype}:{comp}")) % (10**10))
        lines.append(f'{comp_id}["{ctype}: {comp.split(".")[-1]}"]')

        intent_filters = ep.get("intent_filters") or []
        for idx, f in enumerate(intent_filters, start=1):
            actions = f.get("actions") or []
            categories = f.get("categories") or []
            if not actions and not categories:
                continue

            if_id = f"{comp_id}_IF{idx}"
            lines.append(f'{if_id}(["intent-filter #{idx}"])')
            lines.append(f"{comp_id} --> {if_id}")

            for a in actions[:10]:
                a_id = "A_" + str(abs(hash(f"{if_id}:A:{a}")) % (10**10))
                safe = a.replace('"', "'")
                lines.append(f'{a_id}["action: {safe.split(".")[-1]}"]')
                lines.append(f"{if_id} --> {a_id}")

            for c in categories[:10]:
                c_id = "K_" + str(abs(hash(f"{if_id}:C:{c}")) % (10**10))
                safe = c.replace('"', "'")
                lines.append(f'{c_id}["category: {safe.split(".")[-1]}"]')
                lines.append(f"{if_id} --> {c_id}")

    if len(lines) == 1:
        lines.append('EMPTY["No exported components / intent-filters detected"]')
    return "\n".join(lines)


SENSITIVE_PERMISSIONS: Dict[str, int] = {
    # Weight = relative severity contribution (total later normalized to 0..40)
    "android.permission.READ_SMS": 10,
    "android.permission.RECEIVE_SMS": 10,
    "android.permission.SEND_SMS": 10,
    "android.permission.READ_CONTACTS": 7,
    "android.permission.WRITE_CONTACTS": 7,
    "android.permission.GET_ACCOUNTS": 6,
    "android.permission.READ_CALL_LOG": 9,
    "android.permission.WRITE_CALL_LOG": 9,
    "android.permission.RECORD_AUDIO": 8,
    "android.permission.CAMERA": 8,
    "android.permission.ACCESS_FINE_LOCATION": 8,
    "android.permission.ACCESS_COARSE_LOCATION": 5,
    "android.permission.READ_EXTERNAL_STORAGE": 4,
    "android.permission.WRITE_EXTERNAL_STORAGE": 6,
    "android.permission.MANAGE_EXTERNAL_STORAGE": 10,
    "android.permission.READ_PHONE_STATE": 6,
    "android.permission.CALL_PHONE": 6,
    "android.permission.REQUEST_INSTALL_PACKAGES": 9,
    "android.permission.SYSTEM_ALERT_WINDOW": 9,
    "android.permission.BIND_ACCESSIBILITY_SERVICE": 10,
}


def _calc_risk_score(
    components: List[Component], permissions: List[str], manifest_risks: List[Dict[str, Any]]
) -> Tuple[int, Dict[str, Any]]:
    total = len(components)
    exported = [c for c in components if c.exported]
    exported_count = len(exported)

    # 0..55: based on exported surface (all component types)
    exported_ratio = (exported_count / total) if total else 0.0
    exported_score = round(exported_ratio * 55)

    # 0..30: sensitive permissions presence, weighted
    perm_hits = []
    perm_points = 0
    for p in permissions or []:
        if p in SENSITIVE_PERMISSIONS:
            perm_hits.append(p)
            perm_points += SENSITIVE_PERMISSIONS[p]

    perm_cap = sum(SENSITIVE_PERMISSIONS.values()) or 1
    perm_score = round(min(30, (perm_points / perm_cap) * 30))

    # 0..15: critical manifest risks
    manifest_points = 0
    manifest_hits = []
    for r in manifest_risks or []:
        rid = r.get("id")
        if rid:
            manifest_hits.append(rid)
        sev = (r.get("severity") or "").upper()
        if sev == "CRITICAL":
            manifest_points += 10
        elif sev == "HIGH":
            manifest_points += 7
        elif sev == "MEDIUM":
            manifest_points += 4
        else:
            manifest_points += 2

    manifest_score = int(min(15, manifest_points))

    score = int(max(0, min(100, exported_score + perm_score + manifest_score)))
    details = {
        "exported_score": exported_score,
        "perm_score": perm_score,
        "manifest_score": manifest_score,
        "sensitive_permissions": sorted(set(perm_hits)),
        "manifest_risks": sorted(set(manifest_hits)),
        "exported_ratio": exported_ratio,
    }
    return score, details


def get_attack_surface(apk_path: str) -> Dict[str, Any]:
    try:
        app = APK(apk_path)
        package, application, components, permissions = _extract_components_from_manifest(app)
        critical_manifest_risks = _detect_critical_manifest_risks(application)

        by_type: Dict[str, List[Component]] = {"activity": [], "service": [], "receiver": []}
        for c in components:
            by_type[c.type].append(c)

        exported_components = [c for c in components if c.exported]
        risk_score, risk_details = _calc_risk_score(components, permissions, critical_manifest_risks)

        entry_points = []
        for c in exported_components:
            ep: Dict[str, Any] = {
                "type": c.type,
                "name": c.name,
                "exported_reason": c.exported_reason,
                "permission": c.permission,
                "risk_level": _entry_point_risk_level(c.permission),
                "intent_filters": c.intent_filters,
            }
            if c.type == "activity":
                ep["adb_exploit_command"] = _adb_start_activity_command(package, c.name)
            entry_points.append(ep)

        exploitation_roadmap = [
            {
                "component_name": ep["name"],
                "risk_level": ep.get("risk_level", "UNKNOWN"),
                "adb_test_command": ep.get("adb_exploit_command")
                or "N/A (not an Activity — use intents/broadcast/dumpsys for manual testing)",
            }
            for ep in entry_points
        ]

        mermaid_graph = build_mermaid_graph(entry_points)

        smart_permissions = _categorize_declared_permissions(sorted(permissions))

        return {
            "status": "success",
            "apk_path": apk_path,
            "package": package,
            "permissions": sorted(permissions),
            "permissions_count": len(permissions),
            "sensitive_permissions": risk_details["sensitive_permissions"],
            "smart_permissions": smart_permissions,
            "critical_manifest_risks": critical_manifest_risks,
            "risk_score": risk_score,
            "risk_score_details": risk_details,
            "totals": {
                "activities": len(by_type["activity"]),
                "services": len(by_type["service"]),
                "receivers": len(by_type["receiver"]),
                "components": len(components),
            },
            "exported": {
                "activities": len([c for c in by_type["activity"] if c.exported]),
                "services": len([c for c in by_type["service"] if c.exported]),
                "receivers": len([c for c in by_type["receiver"] if c.exported]),
                "components": len(exported_components),
            },
            "entry_points": entry_points,
            "mermaid_graph": mermaid_graph,
            "exploitation_roadmap": exploitation_roadmap,
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}