"""
STIX 2.1 Bundle Verification and Validation Engine.
Re-parses exported STIX bundles, verifies schema compliance, checks observable pattern syntax,
and validates referential integrity.
"""

import json
from pathlib import Path
from typing import Dict, Any, List, Optional, Union
import stix2
from pydantic import BaseModel, Field

from intelgraph.logging_config import logger


class STIXValidationReport(BaseModel):
    """Validation report detailing bundle compliance."""
    is_valid: bool
    stix_version: str
    bundle_id: str
    total_objects: int
    object_breakdown: Dict[str, int] = Field(default_factory=dict)
    valid_patterns: int = 0
    invalid_patterns: int = 0
    broken_references: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class STIXValidator:
    """Validates STIX 2.1 JSON bundles."""

    def validate_bundle(
        self,
        bundle_content_or_path: Union[str, Path, dict]
    ) -> STIXValidationReport:
        """
        Validate STIX 2.1 bundle from JSON string, file path, or dictionary.
        """
        raw_text = ""
        data: Optional[Dict[str, Any]] = None

        try:
            if isinstance(bundle_content_or_path, (str, Path)) and Path(bundle_content_or_path).is_file():
                raw_text = Path(bundle_content_or_path).read_text(encoding="utf-8")
                data = json.loads(raw_text)
            elif isinstance(bundle_content_or_path, str):
                raw_text = bundle_content_or_path
                data = json.loads(raw_text)
            elif isinstance(bundle_content_or_path, dict):
                data = bundle_content_or_path
                raw_text = json.dumps(data)
            else:
                return STIXValidationReport(
                    is_valid=False,
                    stix_version="unknown",
                    bundle_id="none",
                    total_objects=0,
                    errors=["Unsupported input type for validation"],
                )
        except Exception as e:
            return STIXValidationReport(
                is_valid=False,
                stix_version="unknown",
                bundle_id="none",
                total_objects=0,
                errors=[f"Failed to parse JSON: {e}"],
            )

        # 1. Parse via stix2 library
        try:
            parsed_bundle = stix2.parse(raw_text, allow_custom=True)
        except Exception as e:
            return STIXValidationReport(
                is_valid=False,
                stix_version="unknown",
                bundle_id=data.get("id", "unknown"),
                total_objects=len(data.get("objects", [])),
                errors=[f"STIX 2.1 parsing failed: {e}"],
            )

        if not hasattr(parsed_bundle, "objects"):
            return STIXValidationReport(
                is_valid=False,
                stix_version="unknown",
                bundle_id=getattr(parsed_bundle, "id", "unknown"),
                total_objects=0,
                errors=["Parsed STIX object is not a Bundle"],
            )

        bundle_id = getattr(parsed_bundle, "id", "unknown")
        objects = parsed_bundle.objects
        object_map: Dict[str, Any] = {obj.id: obj for obj in objects if hasattr(obj, "id")}

        breakdown: Dict[str, int] = {}
        broken_refs: List[str] = []
        errors: List[str] = []
        valid_patterns = 0
        invalid_patterns = 0

        # 2. Inspect every object in the bundle
        for obj in objects:
            obj_type = getattr(obj, "type", "unknown")
            breakdown[obj_type] = breakdown.get(obj_type, 0) + 1

            # Validate Indicator pattern
            if obj_type == "indicator":
                pattern = getattr(obj, "pattern", "")
                pattern_type = getattr(obj, "pattern_type", "")
                if pattern_type != "stix":
                    errors.append(f"Indicator {obj.id} pattern_type '{pattern_type}' is not 'stix'")
                if pattern and pattern.startswith("[") and pattern.endswith("]"):
                    valid_patterns += 1
                else:
                    invalid_patterns += 1
                    errors.append(f"Indicator {obj.id} contains malformed pattern: '{pattern}'")

            # Validate Relationship referential integrity
            if obj_type == "relationship":
                src_ref = getattr(obj, "source_ref", None)
                tgt_ref = getattr(obj, "target_ref", None)
                if src_ref and src_ref not in object_map:
                    broken_refs.append(f"Relationship {obj.id}: source_ref '{src_ref}' not in bundle")
                if tgt_ref and tgt_ref not in object_map:
                    broken_refs.append(f"Relationship {obj.id}: target_ref '{tgt_ref}' not in bundle")

        is_valid = len(errors) == 0 and len(broken_refs) == 0

        return STIXValidationReport(
            is_valid=is_valid,
            stix_version="2.1",
            bundle_id=bundle_id,
            total_objects=len(objects),
            object_breakdown=breakdown,
            valid_patterns=valid_patterns,
            invalid_patterns=invalid_patterns,
            broken_references=broken_refs,
            errors=errors,
        )


# Global validator instance
stix_validator = STIXValidator()
