#!/usr/bin/env python3
"""Provision the pinned Assistant V3.2 semantic proof NLI model.

Downloads only the files the runtime loads (config, tokenizer, safetensors
weights) at the pinned revision into the pinned local path, then verifies the
weight size and SHA-256 exactly as the runtime does before loading.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from services.assistant.v3.semantic_proof.models import (  # noqa: E402
    MULTILINGUAL_MINILMV2_L6,
)
from services.assistant.v3.semantic_proof.runtime import (  # noqa: E402
    _verify_pinned_model,
)

ALLOW_PATTERNS = (
    "config.json",
    "model.safetensors",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "*.model",
    "vocab.txt",
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Download the pinned V3.2 semantic proof model "
            f"({MULTILINGUAL_MINILMV2_L6.model_id}) and verify its weights."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show the plan without downloading or writing files.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Only verify an existing download.",
    )
    args = parser.parse_args()

    spec = MULTILINGUAL_MINILMV2_L6
    target = Path(spec.local_path)
    print(f"Model: {spec.model_id}@{spec.revision}")
    print(f"Target: {target}")
    print(f"Files: {', '.join(ALLOW_PATTERNS)}")
    if args.dry_run:
        print("Dry run: nothing downloaded.")
        return 0

    if not args.verify_only:
        from huggingface_hub import snapshot_download

        target.mkdir(parents=True, exist_ok=True)
        snapshot_download(
            repo_id=spec.model_id,
            revision=spec.revision,
            local_dir=str(target),
            allow_patterns=list(ALLOW_PATTERNS),
            # Root files only: skip onnx/, openvino/ and other variants.
            ignore_patterns=["*/*"],
        )

    try:
        _verify_pinned_model(str(target))
    except RuntimeError as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1
    print(
        "Verified: "
        f"{spec.weight_file} {spec.weight_size_bytes} bytes, sha256 {spec.weight_sha256}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
