"""
STIX 2.1 Threat Intelligence Export Engine.
Serializes validated indicators, explicit relationships, and source provenance into
RFC-compliant OASIS STIX 2.1 bundles using the official stix2 library.

STIX 2.1 Confidence Semantics & Mapping:
---------------------------------------
- Standard STIX 2.1 'confidence' (integer 0-100) represents the creator's confidence
  in the absolute correctness of the assertion.
- IntelGraph heuristic scores represent dynamic Evidence Confidence (sufficiency of
  observations, multi-source corroboration, and temporal recency). They do NOT represent
  probability of maliciousness, compromise, or confirmed threat status.
- To prevent semantic distortion, standard STIX 'confidence' is only populated when an
  explicit creator assertion exists (e.g. asserted_confidence). Otherwise, standard
  'confidence' is omitted from SDOs in accordance with the STIX 2.1 specification.
- The dynamic calculated heuristic score is transparently exported in the custom property
  'x_intelgraph_evidence_score', alongside 'x_intelgraph_rating_tier'.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import stix2

from intelgraph.config import config
from intelgraph.indicators.models import IndicatorRecord
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger
from intelgraph.scoring.model import confidence_scorer


def build_stix_pattern(ioc_type: IOCType, value: str) -> str:
    """Construct an OASIS STIX 2.1 compliant observable pattern expression."""
    clean_val = value.replace("'", "\\'")

    if ioc_type == IOCType.DOMAIN:
        return f"[domain-name:value = '{clean_val}']"
    elif ioc_type == IOCType.IPV4:
        return f"[ipv4-addr:value = '{clean_val}']"
    elif ioc_type == IOCType.IPV6:
        return f"[ipv6-addr:value = '{clean_val}']"
    elif ioc_type == IOCType.MD5:
        return f"[file:hashes.'MD5' = '{clean_val}']"
    elif ioc_type == IOCType.SHA1:
        return f"[file:hashes.'SHA-1' = '{clean_val}']"
    elif ioc_type == IOCType.SHA256:
        return f"[file:hashes.'SHA-256' = '{clean_val}']"
    elif ioc_type == IOCType.URL:
        return f"[url:value = '{clean_val}']"
    else:
        raise ValueError(f"Unsupported IOC type for STIX pattern: {ioc_type}")


def map_relationship_type_to_stix(rel_type: str) -> str:
    """Map platform internal relationship types to STIX 2.1 vocabulary or hyphenated canonicals."""
    mapping = {
        "resolves-to": "resolves-to",
        "drops-file": "drops",
        "delivers-payload": "delivers",
        "communicates-with": "communicates-with",
        "associated-with": "related-to",
        "hosted-on": "hosted-on",
        "url-uses-hostname": "related-to",
        "shared-campaign": "attributed-to",
        "corroborates": "corroborates",
        "corroborated-by": "corroborated-by",
    }
    return mapping.get(rel_type.lower().strip(), "related-to")


def filter_relationships_for_indicator_scope(
    indicators: list[IndicatorRecord],
    relationships: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Keep only relationships whose two endpoints are present in the selected indicator set.

    This mirrors the endpoint lookup used during STIX serialization so the UI's
    displayed relationship scope cannot count edges that the exporter will drop.
    Both database IDs and values (normalized and raw) are indexed, matching the exporter.
    """
    if not relationships:
        return []

    included_keys: set[str] = set()
    for indicator in indicators:
        if getattr(indicator, "id", None):
            included_keys.add(str(indicator.id))
        if getattr(indicator, "normalized_value", None):
            included_keys.add(str(indicator.normalized_value))
        if getattr(indicator, "raw_value", None):
            included_keys.add(str(indicator.raw_value))

    scoped_relationships: list[dict[str, Any]] = []
    for relationship in relationships:
        src_id = str(relationship.get("source_indicator_id") or "")
        src_val = str(relationship.get("source_value") or "")
        tgt_id = str(relationship.get("target_indicator_id") or "")
        tgt_val = str(relationship.get("target_value") or "")

        has_source = (src_id in included_keys if src_id else False) or (src_val in included_keys if src_val else False)
        has_target = (tgt_id in included_keys if tgt_id else False) or (tgt_val in included_keys if tgt_val else False)

        if has_source and has_target:
            scoped_relationships.append(relationship)

    return scoped_relationships


class STIXExporter:
    """Exports IntelGraph indicators, relationships, and identities into STIX 2.1 bundles."""

    def __init__(self, exports_dir: Path | None = None):
        self.exports_dir = (exports_dir or config.exports_dir).resolve()
        self.exports_dir.mkdir(parents=True, exist_ok=True)

    def export_indicators(
        self,
        indicators: list[IndicatorRecord],
        relationships: list[dict[str, Any]] | None = None,
        bundle_name: str | None = None,
        include_identities: bool = True,
    ) -> tuple[stix2.Bundle, str, Path]:
        """
        Build and serialize a STIX 2.1 bundle from indicators and relationships.
        Returns: (bundle_object, serialized_json_string, output_file_path)
        """
        stix_objects: list[Any] = []
        indicator_id_map: dict[str, str] = {}  # internal_id -> stix_id
        source_identity_map: dict[str, str] = {}  # source_name -> stix_identity_id

        # 1. Generate Identity objects for distinct reporting sources
        if include_identities:
            seen_sources = set()
            for ind in indicators:
                for obs in ind.observations:
                    src = obs.source_name.strip()
                    if src and src not in seen_sources:
                        seen_sources.add(src)
                        # Differentiate identity classes (sensor/system vs organization)
                        is_sensor = any(
                            k in src.lower() for k in ["sensor", "honeypot", "collector", "scanner", "probe", "agent"]
                        )
                        id_class = "system" if is_sensor else "organization"
                        identity = stix2.Identity(
                            name=src,
                            identity_class=id_class,
                            description=f"Intelligence source or telemetry sensor ({id_class}): {src}",
                        )
                        stix_objects.append(identity)
                        source_identity_map[src] = identity.id

        # 2. Generate STIX 2.1 Indicator objects
        for ind in indicators:
            pattern = build_stix_pattern(ind.type, ind.normalized_value)

            # Honest handling of nullable first_seen with documented export-time validity
            if ind.first_seen:
                stix_valid_from = ind.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ")
                last_seen_str = ind.last_seen.strftime("%Y-%m-%dT%H:%M:%SZ") if ind.last_seen else "undated"
                timing_note = f" (validity begins at earliest observation: {stix_valid_from}; latest observation: {last_seen_str})"
            else:
                stix_valid_from = ind.created_at.strftime("%Y-%m-%dT%H:%M:%SZ")
                timing_note = " (valid_from assigned from record creation timestamp; original observation was undated)"

            # Collect and deduplicate external references from observations
            ext_refs: list[stix2.ExternalReference] = []
            seen_refs: set[tuple[str, str]] = set()
            primary_created_by_ref = None

            for obs in ind.observations:
                if obs.source_ref:
                    clean_src = (obs.source_name or "Unknown").strip()
                    clean_ref = str(obs.source_ref).strip()
                    ref_key = (clean_src, clean_ref)
                    if ref_key not in seen_refs:
                        seen_refs.add(ref_key)
                        ref_kwargs: dict[str, Any] = {
                            "source_name": clean_src,
                            "description": obs.evidence_description or "Observation provenance",
                        }
                        if clean_ref.startswith(("http://", "https://")):
                            ref_kwargs["url"] = clean_ref
                        else:
                            ref_kwargs["external_id"] = clean_ref
                        ext_refs.append(stix2.ExternalReference(**ref_kwargs))
                if not primary_created_by_ref and obs.source_name in source_identity_map:
                    primary_created_by_ref = source_identity_map[obs.source_name]

            # Dynamic Heuristic Evidence Assessment (never silently fall back to default stored 50.0)
            assessment = confidence_scorer.calculate_score(ind)
            calculated_score = float(round(assessment.score, 2))

            desc = (
                f"IntelGraph indicator record with {ind.observation_count} observation(s). "
                f"Evidence Corroboration Rating: {calculated_score:.1f}/100 ({assessment.rating_tier}). "
                f"IntelGraph Evidence Confidence evaluates reporting reliability, multi-source corroboration, and recency; "
                f"it does not represent probability of maliciousness, compromise, or an automated blocking threshold.{timing_note}"
            )

            # Construct STIX Indicator
            kwargs: dict[str, Any] = {
                "name": f"{ind.type.value.upper()} - {ind.normalized_value}",
                "description": desc,
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": stix_valid_from,
                "labels": ind.tags if ind.tags else ["threat-intel"],
                "allow_custom": True,
                "custom_properties": {
                    "x_intelgraph_evidence_score": calculated_score,
                    "x_intelgraph_rating_tier": assessment.rating_tier,
                    "x_intelgraph_observation_count": ind.observation_count,
                    "x_intelgraph_synthetic": bool(ind.is_synthetic),
                },
            }

            # Semantics: Only populate standard STIX confidence if explicitly asserted by creator/analyst;
            # otherwise omit standard confidence in favor of x_intelgraph_evidence_score.
            if hasattr(ind, "asserted_confidence") and ind.asserted_confidence is not None:
                kwargs["confidence"] = int(ind.asserted_confidence)

            if primary_created_by_ref:
                kwargs["created_by_ref"] = primary_created_by_ref
            if ext_refs:
                kwargs["external_references"] = ext_refs

            stix_ind = stix2.Indicator(**kwargs)
            stix_objects.append(stix_ind)

            # Map internal UUID, normalized value, and raw value to STIX id
            if ind.id:
                indicator_id_map[str(ind.id)] = stix_ind.id
            if ind.normalized_value:
                indicator_id_map[str(ind.normalized_value)] = stix_ind.id
            if getattr(ind, "raw_value", None):
                indicator_id_map[str(ind.raw_value)] = stix_ind.id

        # 3. Generate STIX 2.1 Relationship objects
        if relationships:
            for rel in filter_relationships_for_indicator_scope(indicators, relationships):
                src_id = str(rel.get("source_indicator_id") or "")
                src_val = str(rel.get("source_value") or "")
                tgt_id = str(rel.get("target_indicator_id") or "")
                tgt_val = str(rel.get("target_value") or "")

                stix_src_id = (indicator_id_map.get(src_id) if src_id else None) or (
                    indicator_id_map.get(src_val) if src_val else None
                )
                stix_tgt_id = (indicator_id_map.get(tgt_id) if tgt_id else None) or (
                    indicator_id_map.get(tgt_val) if tgt_val else None
                )

                if stix_src_id and stix_tgt_id:
                    stix_rel_type = map_relationship_type_to_stix(rel.get("relationship_type", "related-to"))
                    rel_desc = rel.get("description") or "Evidence-backed relationship"
                    rel_kwargs: dict[str, Any] = {
                        "source_ref": stix_src_id,
                        "target_ref": stix_tgt_id,
                        "relationship_type": stix_rel_type,
                        "description": rel_desc,
                        "allow_custom": True,
                        "custom_properties": {
                            "x_intelgraph_association_class": rel.get("association_class", "DIRECT_EVIDENCE"),
                            "x_intelgraph_synthetic": bool(rel.get("is_synthetic", False)),
                        },
                    }
                    # Only populate standard confidence on relationship if explicitly asserted
                    if "asserted_confidence" in rel and rel["asserted_confidence"] is not None:
                        rel_kwargs["confidence"] = int(rel["asserted_confidence"])

                    if rel.get("source_ref"):
                        rel_kwargs["external_references"] = [
                            stix2.ExternalReference(
                                source_name="Relationship Provenance",
                                external_id=str(rel["source_ref"]),
                            )
                        ]
                    stix_rel = stix2.Relationship(**rel_kwargs)
                    stix_objects.append(stix_rel)

        # 4. Construct STIX 2.1 Bundle
        bundle = stix2.Bundle(objects=stix_objects, allow_custom=True)
        serialized_bundle = bundle.serialize(pretty=True)
        # STIX 2.1 requires the bundle objects array, including for an empty export.
        serialized_payload = json.loads(serialized_bundle)
        serialized_payload["objects"] = serialized_payload.get("objects") or []
        serialized_bundle = json.dumps(serialized_payload, indent=4)

        # 5. Persist to data/exports/ with strict directory traversal protection
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        if bundle_name:
            clean_name = Path(bundle_name).name
            clean_name = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", clean_name)
            if not clean_name.endswith(".json"):
                clean_name += ".json"
        else:
            clean_name = f"intelgraph_stix21_{timestamp_str}.json"

        output_path = (self.exports_dir / clean_name).resolve()
        if not str(output_path).startswith(str(self.exports_dir)):
            raise ValueError(f"Security error: Invalid bundle name causing path traversal: {bundle_name}")

        output_path.write_text(serialized_bundle, encoding="utf-8")
        logger.info(f"Saved STIX 2.1 bundle with {len(stix_objects)} objects to {output_path}")

        return bundle, serialized_bundle, output_path


# Global exporter instance
stix_exporter = STIXExporter()
