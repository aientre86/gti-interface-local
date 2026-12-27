"""In-memory MITRE ATT&CK Enterprise Matrix & Threat Actor Profile Runner (BYOK).

Combines the logic of `Mitre_Attack_Enterprise_Matrix_Visualisation.py` and
`threat_profile_generator.py` in pure BYOK mode (API key supplied per request;
no `.env` or `cred.yaml` read), with shared actor-ID lookup caching, real-time
progress callbacks, and formatted `.xlsx` / `.json` / `.html` output generators.
"""

from __future__ import annotations

from collections import Counter
import io
import json
from pathlib import Path
import tempfile
import time
from typing import Any, Callable

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
import requests

VT_BASE_URL = "https://www.virustotal.com/api/v3"
MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
STIX_CACHE_PATH = Path(tempfile.gettempdir()) / "gti_mitre_enterprise_attack.json"

TACTICS_TO_EXTRACT = {
    "TA0001": "Initial Access",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

TA_PROFILE_COLUMNS = [
    "S/N",
    "Threat Actor Group",
    "Attribution (country/region/subregion)",
    "Motivation",
    "Targeted Industries",
    "Targeted Regions / Countries",
]

TECHNIQUE_FREQ_COLUMNS = [
    "tactic_id",
    "tactic_name",
    "technique_id",
    "name",
    "frequency",
    "threat_actors",
    "url",
]

HEADER_GRAY_HEX = "D9D9D9"
EXCEL_COLUMN_WIDTH = 25

ProgressCallback = Callable[[dict[str, Any]], None]

# In-memory cache for parsed MITRE STIX matrix
_PARSED_STIX_CACHE: tuple[list[dict], dict[str, list[dict]], dict[str, list[dict]], dict[str, dict]] | None = None


def parse_actor_list_text(text: str) -> list[str]:
    """Parses threat actor names from text (newline/comma separated, ignores # comments)."""
    actors: list[str] = []
    seen: set[str] = set()
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for part in line.split(","):
            cleaned = part.strip().strip('"').strip("'")
            if not cleaned or cleaned.startswith("#"):
                continue
            key = cleaned.lower()
            if key not in seen:
                seen.add(key)
                actors.append(cleaned)
    return actors


# =============================================================================
# MITRE ATT&CK STIX DATA PARSING
# =============================================================================

def _get_mitre_id_and_url(stix_item: dict[str, Any]) -> tuple[str | None, str]:
    for ref in stix_item.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return None, ""


def parse_mitre_matrix_data(stix_bundle: dict[str, Any]):
    objects = stix_bundle.get("objects", [])
    tactics_by_stix_id: dict[str, dict[str, Any]] = {}
    all_tactics_by_shortname: dict[str, dict[str, Any]] = {}
    tactic_order_refs: list[str] = []

    for item in objects:
        is_inactive = bool(item.get("revoked") or item.get("x_mitre_deprecated"))
        item_type = item.get("type")
        if item_type == "x-mitre-matrix" and not is_inactive:
            tactic_order_refs = item.get("tactic_refs", [])
        elif item_type == "x-mitre-tactic":
            tactic_id, url = _get_mitre_id_and_url(item)
            if tactic_id:
                tactic_info = {
                    "name": item["name"],
                    "shortname": item.get("x_mitre_shortname", ""),
                    "id": tactic_id,
                    "url": url or f"https://attack.mitre.org/tactics/{tactic_id}/",
                }
                if not is_inactive:
                    tactics_by_stix_id[item["id"]] = tactic_info
                    if tactic_info["shortname"]:
                        all_tactics_by_shortname[tactic_info["shortname"]] = tactic_info
                elif tactic_info["shortname"] and tactic_info["shortname"] not in all_tactics_by_shortname:
                    all_tactics_by_shortname[tactic_info["shortname"]] = tactic_info

    ordered_tactics = [
        tactics_by_stix_id[ref]
        for ref in tactic_order_refs
        if ref in tactics_by_stix_id
    ]
    tactic_by_shortname = {t["shortname"]: t for t in ordered_tactics}
    tactic_order_index = {t["shortname"]: idx for idx, t in enumerate(ordered_tactics)}

    techniques_by_tactic: dict[str, list[dict[str, Any]]] = {t["shortname"]: [] for t in ordered_tactics}
    subtechniques_by_parent: dict[str, list[dict[str, Any]]] = {}
    technique_lookup: dict[str, dict[str, str]] = {}
    inactive_technique_lookup: dict[str, dict[str, str]] = {}

    for item in objects:
        if item.get("type") != "attack-pattern":
            continue
        tech_id, url = _get_mitre_id_and_url(item)
        if not tech_id:
            continue

        is_revoked = bool(item.get("revoked"))
        is_deprecated = bool(item.get("x_mitre_deprecated"))
        is_inactive = is_revoked or is_deprecated

        lookup_tactics = all_tactics_by_shortname if is_inactive else tactic_by_shortname
        matched_shortnames = sorted(
            {
                phase.get("phase_name")
                for phase in item.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
                and phase.get("phase_name") in lookup_tactics
            },
            key=lambda s: (tactic_order_index.get(s, 999), s),
        )
        tactic_ids = ", ".join(lookup_tactics[s]["id"] for s in matched_shortnames)
        tactic_names = ", ".join(lookup_tactics[s]["name"] for s in matched_shortnames)

        normalized_id = tech_id.replace(".", "/")
        tech_url = url or f"https://attack.mitre.org/techniques/{normalized_id}"

        if is_inactive:
            status_tag = "Revoked" if is_revoked else "Deprecated"
            inactive_technique_lookup.setdefault(
                normalized_id,
                {
                    "tactic_id": tactic_ids,
                    "tactic_name": tactic_names,
                    "name": f"{item['name']} ({status_tag})",
                    "url": tech_url,
                },
            )
            continue

        technique_lookup[normalized_id] = {
            "tactic_id": tactic_ids,
            "tactic_name": tactic_names,
            "name": item["name"],
            "url": tech_url,
        }

        is_sub = item.get("x_mitre_is_subtechnique", False) or ("." in tech_id)
        if is_sub:
            parent_id, sub_num = tech_id.split(".", 1)
            subtechniques_by_parent.setdefault(parent_id, []).append({
                "id": normalized_id,
                "dot_id": tech_id,
                "name": item["name"],
                "display_id": f"{parent_id}\\{sub_num}",
                "url": url or f"https://attack.mitre.org/techniques/{parent_id}/{sub_num}",
            })
        else:
            parent_entry = {
                "id": tech_id,
                "name": item["name"],
                "url": url or f"https://attack.mitre.org/techniques/{tech_id}",
            }
            for phase_name in matched_shortnames:
                techniques_by_tactic[phase_name].append(parent_entry)

    # Merge revoked/deprecated fallback entries into technique_lookup (active entries take priority)
    for norm_id, info in inactive_technique_lookup.items():
        if norm_id not in technique_lookup:
            technique_lookup[norm_id] = info

    # Ensure sub-techniques inherit parent tactic_id/tactic_name if missing in STIX
    for norm_id, info in technique_lookup.items():
        if "/" in norm_id and not info.get("tactic_id"):
            parent_info = technique_lookup.get(norm_id.split("/", 1)[0], {})
            info["tactic_id"] = parent_info.get("tactic_id", "")
            info["tactic_name"] = parent_info.get("tactic_name", "")

    for techs in techniques_by_tactic.values():
        techs.sort(key=lambda t: t["name"].lower())
    for subs in subtechniques_by_parent.values():
        subs.sort(key=lambda s: s["name"].lower())

    return ordered_tactics, techniques_by_tactic, subtechniques_by_parent, technique_lookup


def load_parsed_mitre_stix(progress_cb: ProgressCallback | None = None):
    global _PARSED_STIX_CACHE
    if _PARSED_STIX_CACHE is not None:
        return _PARSED_STIX_CACHE

    if STIX_CACHE_PATH.exists():
        if progress_cb:
            progress_cb({"event": "log", "message": "Loading cached MITRE ATT&CK Enterprise STIX data..."})
        with STIX_CACHE_PATH.open("r", encoding="utf-8") as f:
            bundle = json.load(f)
    else:
        if progress_cb:
            progress_cb({"event": "log", "message": "Downloading official MITRE ATT&CK Enterprise STIX data..."})
        resp = requests.get(MITRE_STIX_URL, timeout=60)
        resp.raise_for_status()
        bundle = resp.json()
        try:
            with STIX_CACHE_PATH.open("w", encoding="utf-8") as f:
                json.dump(bundle, f)
        except OSError:
            pass

    _PARSED_STIX_CACHE = parse_mitre_matrix_data(bundle)
    return _PARSED_STIX_CACHE


# =============================================================================
# GTI / VIRUSTOTAL API HELPERS (SHARED)
# =============================================================================

def _pick_best_actor_match(search_results: list[dict[str, Any]], actor_name: str) -> str | None:
    target = actor_name.strip().lower()
    for item in search_results:
        attrs = item.get("attributes") or {}
        if str(attrs.get("name", "")).strip().lower() == target:
            return item.get("id")
    for item in search_results:
        attrs = item.get("attributes") or {}
        for alias in attrs.get("alt_names") or []:
            alias_text = alias.get("value", "") if isinstance(alias, dict) else str(alias)
            if alias_text.strip().lower() == target:
                return item.get("id")
    return search_results[0].get("id") if search_results else None


def find_threat_actor_id(session: requests.Session, actor_name: str) -> str | None:
    if actor_name.startswith("threat-actor--"):
        return actor_name

    search_url = f"{VT_BASE_URL}/collections"
    queries = [
        f'collection_type:threat-actor name:"{actor_name}"',
        f'collection_type:threat-actor "{actor_name}"',
    ]
    for query in queries:
        resp = session.get(search_url, params={"filter": query, "limit": 10}, timeout=30)
        if resp.status_code != 200:
            return None
        results = resp.json().get("data", [])
        cid = _pick_best_actor_match(results, actor_name)
        if cid:
            return cid
    return None


def fetch_actor_techniques(session: requests.Session, collection_id: str) -> list[str]:
    techniques: list[str] = []
    seen: set[str] = set()
    next_url: str | None = f"{VT_BASE_URL}/collections/{collection_id}/attack_techniques"
    params: dict[str, Any] | None = {"limit": 40}

    while next_url:
        resp = session.get(next_url, params=params, timeout=30)
        params = None
        if resp.status_code != 200:
            break
        data = resp.json()
        for item in data.get("data", []):
            tech_id = item.get("id")
            if tech_id:
                norm = str(tech_id).strip().replace(".", "/")
                if norm not in seen:
                    seen.add(norm)
                    techniques.append(norm)
        next_url = (data.get("links") or {}).get("next")
    return techniques


def fetch_actor_profile(session: requests.Session, collection_id: str) -> dict[str, Any]:
    resp = session.get(f"{VT_BASE_URL}/collections/{collection_id}", timeout=30)
    if resp.status_code != 200:
        return {}
    return (resp.json().get("data") or {}).get("attributes") or {}


def fetch_actor_tactic_techniques(session: requests.Session, collection_id: str) -> dict[str, list[str]]:
    tactic_techniques = {label: [] for label in TACTICS_TO_EXTRACT.values()}
    resp = session.get(f"{VT_BASE_URL}/collections/{collection_id}/mitre_tree", timeout=30)
    if resp.status_code != 200:
        return tactic_techniques

    for tactic in (resp.json().get("data") or {}).get("tactics", []):
        tid = tactic.get("id")
        if tid not in TACTICS_TO_EXTRACT:
            continue
        col_name = TACTICS_TO_EXTRACT[tid]
        names: set[str] = set()
        for tech in tactic.get("techniques", []):
            tech_id = str(tech.get("id", ""))
            tech_name = str(tech.get("name", "")).strip()
            if "." not in tech_id and tech_name:
                names.add(tech_name)
        tactic_techniques[col_name] = sorted(names)
    return tactic_techniques


# =============================================================================
# PROFILE PARSING & MITRE OUTPUT GENERATORS
# =============================================================================

def parse_attribution(attributes: dict[str, Any]) -> str:
    regions = attributes.get("source_regions_hierarchy") or []
    if not regions:
        return "unknown"
    primary = regions[0]
    country = primary.get("country") or "Unknown"
    if str(country) == "None":
        country = "Unknown"
    region = primary.get("region") or "Unknown"
    sub_region = primary.get("sub_region") or "Unknown"
    return f"{country}/{region}/{sub_region}"


def parse_motivations(attributes: dict[str, Any]) -> str:
    mots = [
        item.get("value", "").strip()
        for item in (attributes.get("motivations") or [])
        if isinstance(item, dict) and item.get("value")
    ]
    return ", ".join(mots) if mots else "NIL"


def _clean_text(value: Any) -> str:
    text = str(value).strip() if value is not None else ""
    return "" if not text or text.lower() == "none" else text


def parse_targeted_industries(attributes: dict[str, Any]) -> str:
    """Extracts unique targeted industries from GTI targeted_industries_tree (or fallback list)."""
    industries: set[str] = set()
    for item in (attributes.get("targeted_industries_tree") or []):
        if not isinstance(item, dict):
            continue
        group = _clean_text(item.get("industry_group"))
        industry = _clean_text(item.get("industry"))
        label = group or industry
        if label:
            industries.add(label)

    if not industries:
        for item in (attributes.get("targeted_industries") or []):
            if isinstance(item, str):
                label = _clean_text(item)
                if label:
                    industries.add(label)
            elif isinstance(item, dict):
                label = (
                    _clean_text(item.get("industry_group"))
                    or _clean_text(item.get("industry"))
                    or _clean_text(item.get("value"))
                )
                if label:
                    industries.add(label)

    return ", ".join(sorted(industries)) if industries else "NIL"


def parse_targeted_regions(attributes: dict[str, Any]) -> str:
    """Extracts unique targeted countries/regions from GTI targeted_regions_hierarchy."""
    entries: set[str] = set()
    for item in (attributes.get("targeted_regions_hierarchy") or []):
        if not isinstance(item, dict):
            continue
        country = _clean_text(item.get("country"))
        sub_region = _clean_text(item.get("sub_region"))
        region = _clean_text(item.get("region"))

        if country and region:
            entries.add(f"{country} ({region})")
        elif country:
            entries.add(country)
        elif sub_region and region and sub_region.lower() != region.lower():
            entries.add(f"{sub_region} ({region})")
        elif sub_region:
            entries.add(sub_region)
        elif region:
            entries.add(region)

    return ", ".join(sorted(entries)) if entries else "NIL"


def build_actor_profile_row(serial_num: int, actor_name: str, attributes: dict[str, Any]) -> dict[str, Any]:
    return {
        "S/N": serial_num,
        "Threat Actor Group": actor_name,
        "Attribution (country/region/subregion)": parse_attribution(attributes),
        "Motivation": parse_motivations(attributes),
        "Targeted Industries": parse_targeted_industries(attributes),
        "Targeted Regions / Countries": parse_targeted_regions(attributes),
    }


def combine_tactics_across_actors(all_actor_tactics: list[dict[str, list[str]]]) -> dict[str, str]:
    combined: dict[str, str] = {}
    for col_name in TACTICS_TO_EXTRACT.values():
        uniq = {
            name
            for actor_t in all_actor_tactics
            for name in actor_t.get(col_name, [])
            if name and name != "Unknown"
        }
        combined[col_name] = ", ".join(sorted(uniq))
    return combined


def build_technique_actor_map(techniques_by_actor: dict[str, list[str]]):
    actors_by_technique: dict[str, list[str]] = {}
    for actor, tech_list in techniques_by_actor.items():
        for tech_id in tech_list:
            actors_by_technique.setdefault(tech_id, []).append(actor)
    for actors in actors_by_technique.values():
        actors.sort()
    counts = Counter({tid: len(a) for tid, a in actors_by_technique.items()})
    return actors_by_technique, counts


def build_navigator_layer(
    technique_counts: Counter,
    actors_by_technique: dict[str, list[str]],
    actor_names: list[str],
) -> dict[str, Any]:
    min_freq = min(technique_counts.values()) if technique_counts else 1
    max_freq = max(technique_counts.values()) if technique_counts else 1
    nav_techs = []
    for tech_id, count in technique_counts.most_common():
        actors = actors_by_technique.get(tech_id, [])
        nav_techs.append({
            "techniqueID": tech_id.replace("/", "."),
            "score": count,
            "comment": f"Used by {count} threat actor(s): {', '.join(actors)}",
            "enabled": True,
            "showSubtechniques": True,
        })
    return {
        "name": "Threat Actor MITRE ATT&CK Heatmap",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            f"MITRE ATT&CK Enterprise heatmap across {len(actor_names)} threat actor(s): "
            f"{', '.join(actor_names)}"
        ),
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": nav_techs,
        "gradient": {
            "colors": ["#ffff00", "#ffa500", "#ff0000"],
            "minValue": min_freq,
            "maxValue": max_freq,
        },
        "legendItems": [
            {"label": f"Low frequency ({min_freq} actor)", "color": "#ffff00"},
            {"label": "Medium frequency", "color": "#ffa500"},
            {"label": f"High frequency ({max_freq} actors)", "color": "#ff0000"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
    }


def build_interactive_heatmap_html(
    ordered_tactics: list[dict[str, Any]],
    techniques_by_tactic: dict[str, list[dict[str, Any]]],
    subtechniques_by_parent: dict[str, list[dict[str, Any]]],
    actors_by_technique: dict[str, list[str]],
    actor_names: list[str],
) -> str:
    matrix_payload = {"actors": sorted(actor_names), "tactics": []}
    for tactic in ordered_tactics:
        tactic_techs = []
        for tech in techniques_by_tactic[tactic["shortname"]]:
            subs_payload = [
                {
                    "id": sub["dot_id"],
                    "name": sub["name"],
                    "url": sub["url"],
                    "actors": actors_by_technique.get(sub["id"], []),
                }
                for sub in subtechniques_by_parent.get(tech["id"], [])
            ]
            tactic_techs.append({
                "id": tech["id"],
                "name": tech["name"],
                "url": tech["url"],
                "actors": actors_by_technique.get(tech["id"], []),
                "subtechniques": subs_payload,
            })
        matrix_payload["tactics"].append({
            "id": tactic["id"],
            "name": tactic["name"],
            "url": tactic["url"],
            "techniques": tactic_techs,
        })

    data_json = json.dumps(matrix_payload)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>MITRE ATT&amp;CK Enterprise Heatmap</title>
<style>
  :root {{ --bg:#f4f6f9; --card:#fff; --border:#d8dee6; --text:#1f2937; --muted:#6b7280; --header:#1e293b; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
  header {{ background:var(--header); color:#fff; padding:16px 24px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; }}
  header h1 {{ margin:0; font-size:1.25rem; }}
  .stats {{ font-size:0.85rem; color:#cbd5e1; }}
  .toolbar {{ background:var(--card); border-bottom:1px solid var(--border); padding:12px 24px; display:flex; flex-wrap:wrap; align-items:center; gap:12px; position:sticky; top:0; z-index:20; }}
  .toolbar input, .toolbar select, .toolbar button {{ padding:7px 10px; border:1px solid var(--border); border-radius:6px; font-size:0.88rem; background:#fff; }}
  .toolbar input {{ min-width:230px; }}
  .toolbar button {{ cursor:pointer; font-weight:500; }}
  .toolbar button:hover {{ background:#f1f5f9; }}
  .legend {{ margin-left:auto; display:flex; align-items:center; gap:8px; font-size:0.82rem; color:var(--muted); }}
  .legend-bar {{ width:110px; height:12px; border-radius:4px; background:linear-gradient(90deg,#ffff00,#ffa500,#ff0000); border:1px solid #cbd5e1; }}
  .matrix-wrap {{ overflow-x:auto; padding:16px; }}
  .matrix {{ display:flex; align-items:flex-start; gap:8px; min-width:max-content; }}
  .tactic-col {{ width:185px; flex-shrink:0; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; }}
  .tactic-header {{ background:#e2e8f0; padding:10px 8px; text-align:center; border-bottom:1px solid var(--border); }}
  .tactic-header a {{ color:var(--text); text-decoration:none; font-weight:700; font-size:0.85rem; display:block; }}
  .tactic-meta {{ font-size:0.74rem; color:var(--muted); margin-top:3px; }}
  .tech-list {{ padding:6px; display:flex; flex-direction:column; gap:5px; }}
  .tech-card {{ border:1px solid var(--border); border-radius:5px; padding:6px 7px; font-size:0.78rem; cursor:pointer; background:#fff; transition:transform 0.08s ease; }}
  .tech-card:hover {{ transform:translateY(-1px); border-color:#64748b; }}
  .tech-top {{ display:flex; justify-content:space-between; align-items:flex-start; gap:4px; }}
  .tech-name {{ font-weight:600; line-height:1.25; }}
  .tech-id {{ font-size:0.7rem; color:#334155; margin-top:2px; }}
  .badge {{ background:rgba(15,23,42,0.82); color:#fff; border-radius:10px; padding:1px 6px; font-size:0.7rem; font-weight:700; flex-shrink:0; }}
  .sub-list {{ margin-top:5px; padding-left:8px; border-left:2px solid #cbd5e1; display:flex; flex-direction:column; gap:4px; }}
  .sub-card {{ border:1px solid var(--border); border-radius:4px; padding:4px 6px; font-size:0.73rem; background:#f8fafc; cursor:pointer; }}
  .sub-card:hover {{ border-color:#475569; }}
  .hidden {{ display:none !important; }}
  .modal-backdrop {{ position:fixed; inset:0; background:rgba(15,23,42,0.45); display:flex; align-items:center; justify-content:center; z-index:50; }}
  .modal {{ background:#fff; border-radius:10px; max-width:460px; width:92%; padding:20px; box-shadow:0 20px 40px rgba(0,0,0,0.2); }}
  .modal h2 {{ margin:0 0 6px; font-size:1.05rem; }}
  .modal .sub {{ color:var(--muted); font-size:0.85rem; margin-bottom:12px; }}
  .pill-wrap {{ display:flex; flex-wrap:wrap; gap:6px; margin:10px 0 16px; }}
  .pill {{ background:#e2e8f0; color:#0f172a; padding:3px 9px; border-radius:999px; font-size:0.8rem; font-weight:600; }}
  .modal-actions {{ display:flex; justify-content:space-between; align-items:center; }}
  .modal-actions a {{ color:#2563eb; font-size:0.88rem; font-weight:600; text-decoration:none; }}
  .modal-actions button {{ padding:6px 14px; border-radius:6px; border:1px solid var(--border); background:#f8fafc; cursor:pointer; }}
  @media print {{ .toolbar {{ display:none; }} body {{ background:#fff; }} }}
</style>
</head>
<body>
  <header><div><h1>MITRE ATT&amp;CK Enterprise Heatmap</h1><div class="stats" id="stats"></div></div></header>
  <div class="toolbar">
    <input type="text" id="searchInput" placeholder="Search technique name, ID (T1059), or actor..." />
    <select id="actorFilter"><option value="">All Threat Actors</option></select>
    <select id="minFreqFilter">
      <option value="0">Show All Techniques</option>
      <option value="1" selected>Highlighted Only (&ge; 1 actor)</option>
      <option value="2">&ge; 2 actors</option>
      <option value="3">&ge; 3 actors</option>
    </select>
    <button id="toggleSubsBtn">Hide Sub-techniques</button>
    <button onclick="window.print()">Print / Save PDF</button>
    <div class="legend"><span>Low</span><div class="legend-bar"></div><span>High</span></div>
  </div>
  <div class="matrix-wrap"><div class="matrix" id="matrix"></div></div>
  <div class="modal-backdrop hidden" id="modalBackdrop">
    <div class="modal">
      <h2 id="modalTitle"></h2><div class="sub" id="modalSub"></div><div class="pill-wrap" id="modalActors"></div>
      <div class="modal-actions"><a id="modalLink" href="#" target="_blank" rel="noopener">View on attack.mitre.org &rarr;</a><button id="closeModalBtn">Close</button></div>
    </div>
  </div>
<script>
const DATA = {data_json};
let showSubtechniques = true;
function heatColor(freq, minF, maxF) {{
  if (freq <= 0) return "";
  if (maxF === minF) return "#FFA500";
  const scale = (freq - minF) / (maxF - minF);
  const g = scale <= 0.5 ? Math.round(255 - (scale / 0.5) * 90) : Math.round(165 - ((scale - 0.5) / 0.5) * 165);
  return "rgb(255," + g + ",0)";
}}
function initFilters() {{
  const sel = document.getElementById("actorFilter");
  DATA.actors.forEach(a => {{ const o = document.createElement("option"); o.value = a; o.textContent = a; sel.appendChild(o); }});
}}
function openModal(item, matched) {{
  document.getElementById("modalTitle").textContent = item.name + " (" + item.id + ")";
  document.getElementById("modalSub").textContent = matched.length > 0 ? "Used by " + matched.length + " of " + DATA.actors.length + " threat actor(s):" : "Not observed in selected actor(s).";
  const w = document.getElementById("modalActors"); w.innerHTML = "";
  matched.forEach(a => {{ const s = document.createElement("span"); s.className = "pill"; s.textContent = a; w.appendChild(s); }});
  document.getElementById("modalLink").href = item.url;
  document.getElementById("modalBackdrop").classList.remove("hidden");
}}
function render() {{
  const query = document.getElementById("searchInput").value.trim().toLowerCase();
  const selActor = document.getElementById("actorFilter").value;
  const minFreq = parseInt(document.getElementById("minFreqFilter").value, 10);
  const filterActors = list => selActor ? list.filter(a => a === selActor) : list;
  let freqs = [];
  DATA.tactics.forEach(t => t.techniques.forEach(tech => {{
    const c = filterActors(tech.actors).length; if (c > 0) freqs.push(c);
    tech.subtechniques.forEach(sub => {{ const sc = filterActors(sub.actors).length; if (sc > 0) freqs.push(sc); }});
  }}));
  const minF = freqs.length ? Math.min(...freqs) : 1, maxF = freqs.length ? Math.max(...freqs) : 1;
  const matrixEl = document.getElementById("matrix"); matrixEl.innerHTML = "";
  let visibleMatches = 0;
  DATA.tactics.forEach(tactic => {{
    const col = document.createElement("div"); col.className = "tactic-col";
    const listEl = document.createElement("div"); listEl.className = "tech-list";
    let tacticHighlighted = 0;
    tactic.techniques.forEach(tech => {{
      const techActors = filterActors(tech.actors), techFreq = techActors.length;
      const matchingSubs = [];
      tech.subtechniques.forEach(sub => {{
        const subActors = filterActors(sub.actors), subFreq = subActors.length;
        const ok = !query || sub.name.toLowerCase().includes(query) || sub.id.toLowerCase().includes(query) || subActors.some(a => a.toLowerCase().includes(query));
        if (subFreq >= minFreq && ok) matchingSubs.push({{ sub, subActors, subFreq }});
      }});
      const techOk = !query || tech.name.toLowerCase().includes(query) || tech.id.toLowerCase().includes(query) || techActors.some(a => a.toLowerCase().includes(query));
      if (!((techFreq >= minFreq && techOk) || (showSubtechniques && matchingSubs.length > 0))) return;
      if (techFreq > 0) {{ tacticHighlighted++; visibleMatches++; }}
      const card = document.createElement("div"); card.className = "tech-card";
      if (techFreq > 0) card.style.background = heatColor(techFreq, minF, maxF);
      card.innerHTML = '<div class="tech-top"><div class="tech-name">' + tech.name + '</div>' + (techFreq > 0 ? '<span class="badge">' + techFreq + '</span>' : '') + '</div><div class="tech-id">' + tech.id + '</div>';
      card.addEventListener("click", () => openModal(tech, techActors));
      if (showSubtechniques && matchingSubs.length > 0) {{
        const subList = document.createElement("div"); subList.className = "sub-list";
        matchingSubs.forEach(({{ sub, subActors, subFreq }}) => {{
          if (subFreq > 0) {{ tacticHighlighted++; visibleMatches++; }}
          const sc = document.createElement("div"); sc.className = "sub-card";
          if (subFreq > 0) sc.style.background = heatColor(subFreq, minF, maxF);
          sc.innerHTML = '<div class="tech-top"><div>' + sub.name + '</div>' + (subFreq > 0 ? '<span class="badge">' + subFreq + '</span>' : '') + '</div><div class="tech-id">' + sub.id + '</div>';
          sc.addEventListener("click", e => {{ e.stopPropagation(); openModal(sub, subActors); }});
          subList.appendChild(sc);
        }});
        card.appendChild(subList);
      }}
      listEl.appendChild(card);
    }});
    const h = document.createElement("div"); h.className = "tactic-header";
    h.innerHTML = '<a href="' + tactic.url + '" target="_blank" rel="noopener">' + tactic.name + '</a><div class="tactic-meta">' + tactic.id + ' &bull; ' + tacticHighlighted + ' active</div>';
    col.appendChild(h); col.appendChild(listEl); matrixEl.appendChild(col);
  }});
  document.getElementById("stats").textContent = DATA.actors.length + " Threat Actor(s): " + DATA.actors.join(", ") + " | Active cells shown: " + visibleMatches;
}}
document.getElementById("searchInput").addEventListener("input", render);
document.getElementById("actorFilter").addEventListener("change", render);
document.getElementById("minFreqFilter").addEventListener("change", render);
document.getElementById("toggleSubsBtn").addEventListener("click", e => {{ showSubtechniques = !showSubtechniques; e.target.textContent = showSubtechniques ? "Hide Sub-techniques" : "Show Sub-techniques"; render(); }});
document.getElementById("closeModalBtn").addEventListener("click", () => document.getElementById("modalBackdrop").classList.add("hidden"));
document.getElementById("modalBackdrop").addEventListener("click", e => {{ if (e.target.id === "modalBackdrop") e.target.classList.add("hidden"); }});
initFilters(); render();
</script>
</body>
</html>"""


def export_styled_report_excel_bytes(
    records: list[dict[str, Any]],
    columns: list[str],
    sheet_name: str = "Information",
    wrap_commas_in_cols: list[str] | None = None,
    style: str = "profile",
) -> bytes:
    """Builds a formatted `.xlsx` workbook matching threat_profile_generator.py or frequency summary."""
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_name[:31]

    ws.append(columns)
    wrap_set = set(wrap_commas_in_cols or [])
    for rec in records:
        row_vals = []
        for col in columns:
            val = rec.get(col, "")
            if col in wrap_set and isinstance(val, str):
                val = val.replace(", ", ",\n")
            row_vals.append(val)
        ws.append(row_vals)

    if style == "profile":
        header_fill = PatternFill(start_color=HEADER_GRAY_HEX, end_color=HEADER_GRAY_HEX, fill_type="solid")
        thin_border = Border(
            left=Side(style="thin"), right=Side(style="thin"),
            top=Side(style="thin"), bottom=Side(style="thin"),
        )
        align = Alignment(horizontal="center", vertical="top", wrap_text=True)
        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = Font(bold=True)
            cell.alignment = align
            cell.border = thin_border
        for row in ws.iter_rows(min_row=2, max_row=ws.max_row, min_col=1, max_col=ws.max_column):
            for cell in row:
                cell.alignment = align
                cell.border = thin_border
        for col_num in range(1, ws.max_column + 1):
            ws.column_dimensions[get_column_letter(col_num)].width = EXCEL_COLUMN_WIDTH
    else:
        header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF", size=11)
        for col_idx in range(1, len(columns) + 1):
            c = ws.cell(row=1, column=col_idx)
            c.fill = header_fill
            c.font = header_font
            c.alignment = Alignment(horizontal="left", vertical="center")
        for col_idx, col_name in enumerate(columns, start=1):
            max_len = len(str(col_name))
            for row_idx in range(2, len(records) + 2):
                v = ws.cell(row=row_idx, column=col_idx).value
                if v is not None:
                    max_len = max(max_len, len(str(v)))
            ws.column_dimensions[get_column_letter(col_idx)].width = min(max_len + 4, 60)

    ws.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# =============================================================================
# UNIFIED ORCHESTRATOR (RUN MITRE MATRIX, THREAT PROFILES, OR BOTH)
# =============================================================================

def run_threat_actor_analysis(
    actors: list[str],
    vt_api_key: str,
    run_mitre_matrix: bool = True,
    run_threat_profiles: bool = True,
    progress_cb: ProgressCallback | None = None,
) -> dict[str, Any]:
    start_time = time.time()

    def emit(event: str, **kwargs: Any) -> None:
        if progress_cb:
            progress_cb({"event": event, **kwargs})

    if not actors:
        raise ValueError("Please provide at least one threat actor name.")
    if not run_mitre_matrix and not run_threat_profiles:
        raise ValueError("Please select at least one function to run.")
    if not (vt_api_key or "").strip():
        raise ValueError("VirusTotal / GTI API key is required.")

    ordered_tactics = techniques_by_tactic = subtechniques_by_parent = technique_lookup = None
    if run_mitre_matrix:
        ordered_tactics, techniques_by_tactic, subtechniques_by_parent, technique_lookup = (
            load_parsed_mitre_stix(progress_cb=progress_cb)
        )

    session = requests.Session()
    session.headers.update({"x-apikey": vt_api_key.strip(), "Accept": "application/json"})

    techniques_by_actor: dict[str, list[str]] = {}
    profile_rows: list[dict[str, Any]] = []
    all_actor_tactics: list[dict[str, list[str]]] = []
    not_found_actors: list[str] = []

    total = len(actors)
    emit("log", message=f"Starting analysis for {total} threat actor(s)...")

    try:
        for idx, actor_name in enumerate(actors, start=1):
            collection_id = find_threat_actor_id(session, actor_name)
            if not collection_id:
                not_found_actors.append(actor_name)
                emit(
                    "progress",
                    completed=idx,
                    total=total,
                    message=f"[{idx}/{total}] Not found in GTI/VT: {actor_name}",
                )
                continue

            parts = []
            if run_mitre_matrix:
                techs = fetch_actor_techniques(session, collection_id)
                techniques_by_actor[actor_name] = techs
                parts.append(f"{len(techs)} techniques")

            if run_threat_profiles:
                attrs = fetch_actor_profile(session, collection_id)
                tactics = fetch_actor_tactic_techniques(session, collection_id)
                profile_rows.append(build_actor_profile_row(len(profile_rows) + 1, actor_name, attrs))
                all_actor_tactics.append(tactics)
                parts.append("profile + tactics")

            emit(
                "progress",
                completed=idx,
                total=total,
                message=f"[{idx}/{total}] {actor_name} -> {collection_id} ({', '.join(parts)})",
            )
    finally:
        session.close()

    mitre_result = None
    if run_mitre_matrix:
        actors_by_tech, tech_counts = build_technique_actor_map(techniques_by_actor)
        freq_rows = []
        for tech_id, count in tech_counts.most_common():
            info = (technique_lookup or {}).get(tech_id, {})
            freq_rows.append({
                "tactic_id": info.get("tactic_id", ""),
                "tactic_name": info.get("tactic_name", ""),
                "technique_id": tech_id.replace("/", "."),
                "name": info.get("name", ""),
                "frequency": count,
                "threat_actors": ", ".join(actors_by_tech.get(tech_id, [])),
                "url": info.get("url", ""),
            })
        nav_layer = build_navigator_layer(tech_counts, actors_by_tech, list(techniques_by_actor.keys()))
        heatmap_html = build_interactive_heatmap_html(
            ordered_tactics or [],
            techniques_by_tactic or {},
            subtechniques_by_parent or {},
            actors_by_tech,
            list(techniques_by_actor.keys()),
        )
        mitre_result = {
            "frequency_records": freq_rows,
            "navigator_layer": nav_layer,
            "heatmap_html": heatmap_html,
            "unique_techniques": len(freq_rows),
        }

    profile_result = None
    if run_threat_profiles:
        combined_tactics = combine_tactics_across_actors(all_actor_tactics)
        profile_result = {
            "profile_records": profile_rows,
            "combined_tactics_record": combined_tactics,
            "tactic_columns": list(TACTICS_TO_EXTRACT.values()),
        }

    return {
        "mitre": mitre_result,
        "profiles": profile_result,
        "stats": {
            "requested_actors": total,
            "matched_actors": total - len(not_found_actors),
            "not_found_actors": not_found_actors,
            "unique_techniques": mitre_result["unique_techniques"] if mitre_result else 0,
            "profiles_count": len(profile_rows),
            "elapsed_seconds": round(time.time() - start_time, 2),
        },
    }
