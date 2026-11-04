"""
STIX 2.1 Threat Intelligence Export Engine.
Serializes validated indicators, explicit relationships, and source provenance into
RFC-compliant OASIS STIX 2.1 bundles using the official stix2 library.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Union

import stix2
from intelgraph.config import config
from intelgraph.indicators.types import IOCType
from intelgraph.indicators.models import IndicatorRecord
from intelgraph.logging_config import logger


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
    else:
        raise ValueError(f"Unsupported IOC type for STIX pattern: {ioc_type}")


def map_relationship_type_to_stix(rel_type: str) -> str:
    """Map platform internal relationship types to STIX 2.1 vocabulary or hyphenated canonicals."""
    mapping = {
        "resolves-to": "resolves-to",
        "drops-file": "drops",
        "communicates-with": "communicates-with",
        "associated-with": "related-to",
        "hosted-on": "hosted-on",
        "shared-campaign": "attributed-to",
    }
    return mapping.get(rel_type.lower().strip(), "related-to")


class STIXExporter:
    """Exports IntelGraph indicators, relationships, and identities into STIX 2.1 bundles."""

    def __init__(self, exports_dir: Optional[Path] = None):
        self.exports_dir = exports_dir or config.exports_dir
        self.exports_dir.mkdir(parents=True, exist_ok=True)

    def export_indicators(
        self,
        indicators: List[IndicatorRecord],
        relationships: Optional[List[Dict[str, Any]]] = None,
        bundle_name: Optional[str] = None,
        include_identities: bool = True,
    ) -> Tuple[stix2.Bundle, str, Path]:
        """
        Build and serialize a STIX 2.1 bundle from indicators and relationships.
        Returns: (bundle_object, serialized_json_string, output_file_path)
        """
        stix_objects: List[Any] = []
        indicator_id_map: Dict[str, str] = {}  # internal_id -> stix_id
        source_identity_map: Dict[str, str] = {}  # source_name -> stix_identity_id

        # 1. Generate Identity objects for distinct reporting sources
        if include_identities:
            seen_sources = set()
            for ind in indicators:
                for obs in ind.observations:
                    src = obs.source_name.strip()
                    if src and src not in seen_sources:
                        seen_sources.add(src)
                        identity = stix2.Identity(
                            name=src,
                            identity_class="organization",
                            description=f"Intelligence source or telemetry sensor: {src}",
                        )
                        stix_objects.append(identity)
                        source_identity_map[src] = identity.id

        # 2. Generate STIX 2.1 Indicator objects
        for ind in indicators:
            pattern = build_stix_pattern(ind.type, ind.normalized_value)
            stix_valid_from = ind.first_seen.strftime("%Y-%m-%dT%H:%M:%SZ")

            # Collect external references from observations
            ext_refs = []
            primary_created_by_ref = None

            for obs in ind.observations:
                if obs.source_ref:
                    ext_refs.append(
                        stix2.ExternalReference(
                            source_name=obs.source_name,
                            external_id=obs.source_ref,
                            description=obs.evidence_description or "Observation provenance",
                        )
                    )
                if not primary_created_by_ref and obs.source_name in source_identity_map:
                    primary_created_by_ref = source_identity_map[obs.source_name]

            # Construct STIX Indicator
            kwargs: Dict[str, Any] = {
                "name": f"{ind.type.value.upper()} - {ind.normalized_value}",
                "description": f"IntelGraph indicator record with {ind.observation_count} observation(s).",
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": stix_valid_from,
                "confidence": int(round(ind.confidence_score)),
                "labels": ind.tags if ind.tags else ["threat-intel"],
            }
            if primary_created_by_ref:
                kwargs["created_by_ref"] = primary_created_by_ref
            if ext_refs:
                kwargs["external_references"] = ext_refs

            stix_ind = stix2.Indicator(**kwargs)
            stix_objects.append(stix_ind)

            # Map both internal UUID and normalized value to STIX id
            if ind.id:
                indicator_id_map[ind.id] = stix_ind.id
            indicator_id_map[ind.normalized_value] = stix_ind.id

        # 3. Generate STIX 2.1 Relationship objects
        if relationships:
            for rel in relationships:
                src_key = rel.get("source_indicator_id") or rel.get("source_value")
                tgt_key = rel.get("target_indicator_id") or rel.get("target_value")

                stix_src_id = indicator_id_map.get(src_key)
                stix_tgt_id = indicator_id_map.get(tgt_key)

                if stix_src_id and stix_tgt_id:
                    stix_rel_type = map_relationship_type_to_stix(rel.get("relationship_type", "related-to"))
                    stix_rel = stix2.Relationship(
                        source_ref=stix_src_id,
                        target_ref=stix_tgt_id,
                        relationship_type=stix_rel_type,
                        description=rel.get("description") or "Evidence-backed relationship",
                    )
                    stix_objects.append(stix_rel)

        # 4. Construct STIX 2.1 Bundle
        bundle = stix2.Bundle(objects=stix_objects, allow_custom=True)
        serialized_bundle = bundle.serialize(pretty=True)

        # 5. Persist to data/exports/
        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        export_filename = bundle_name or f"intelgraph_stix21_{timestamp_str}.json"
        if not export_filename.endswith(".json"):
            export_filename += ".json"

        output_path = self.exports_dir / export_filename
        output_path.write_text(serialized_bundle, encoding="utf-8")
        logger.info(f"Saved STIX 2.1 bundle with {len(stix_objects)} objects to {output_path}")

        return bundle, serialized_bundle, output_path


# Global exporter instance
stix_exporter = STIXExporter()
