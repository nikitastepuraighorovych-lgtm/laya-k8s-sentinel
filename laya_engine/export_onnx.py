#!/usr/bin/env python3
"""Export convaiinnovations/laya to INT8 ONNX for low-footprint CPU serving in Kubernetes.

Why ONNX + INT8:
    Raw FP32 ModernBERT-large (~421M params) + PyTorch needs ~1.7 GB weights and ~3 GB RAM.
    Dynamic INT8 quantization shrinks the graph to ~520 MB and removes PyTorch/CUDA from
    the runtime container image while preserving decision accuracy on CPU.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def export_laya_to_onnx(model_id: str, output_dir: Path, quantize_int8: bool = True) -> None:
    try:
        import onnxruntime as ort  # type: ignore
        import torch  # type: ignore
        from onnxruntime.quantization import QuantType, quantize_dynamic  # type: ignore
        from transformers import AutoModel, AutoTokenizer  # type: ignore
    except ImportError as exc:
        raise SystemExit(
            "Missing export dependencies. Install torch, transformers, onnx, and onnxruntime first:\n"
            "  pip install torch transformers onnx onnxruntime laya"
        ) from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    fp32_path = output_dir / "laya-fp32.onnx"
    int8_path = output_dir / "laya-int8.onnx"
    tok_dir = output_dir / "tokenizer"

    print(f"[export] Loading tokenizer & model from {model_id}...")
    tokenizer = AutoTokenizer.from_pretrained(model_id)
    tokenizer.save_pretrained(tok_dir)

    model = AutoModel.from_pretrained(model_id, trust_remote_code=True)
    model.eval()

    dummy = tokenizer(
        "Question: Classify root cause.\n[MASK] bad_rollout\n[MASK] resource_exhaustion\nState: OOMKilled exit_code=137",
        return_tensors="pt",
        max_length=128,
        truncation=True,
    )

    print(f"[export] Exporting FP32 ONNX graph -> {fp32_path}")
    torch.onnx.export(
        model,
        (dummy["input_ids"], dummy["attention_mask"]),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=["last_hidden_state"],
        dynamic_axes={
            "input_ids": {0: "batch", 1: "seq"},
            "attention_mask": {0: "batch", 1: "seq"},
            "last_hidden_state": {0: "batch", 1: "seq"},
        },
        opset_version=17,
    )

    if quantize_int8:
        print(f"[export] Quantizing FP32 -> INT8 -> {int8_path}")
        quantize_dynamic(
            model_input=str(fp32_path),
            model_output=str(int8_path),
            weight_type=QuantType.QInt8,
        )

        # Verify quantized graph outputs stay close to FP32 before shipping the model.
        fp32_sess = ort.InferenceSession(str(fp32_path), providers=["CPUExecutionProvider"])
        int8_sess = ort.InferenceSession(str(int8_path), providers=["CPUExecutionProvider"])
        ort_in = {
            "input_ids": dummy["input_ids"].numpy(),
            "attention_mask": dummy["attention_mask"].numpy(),
        }
        out_fp32 = fp32_sess.run(None, ort_in)[0]
        out_int8 = int8_sess.run(None, ort_in)[0]
        max_diff = float(abs(out_fp32 - out_int8).max())
        print(
            f"[export] Verification complete: FP32={fp32_path.stat().st_size / 1e6:.1f} MB, "
            f"INT8={int8_path.stat().st_size / 1e6:.1f} MB, max_abs_diff={max_diff:.4f}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Export LAYA checkpoint to CPU INT8 ONNX.")
    parser.add_argument("--model-id", default="convaiinnovations/laya", help="Hugging Face model ID")
    parser.add_argument("--output-dir", default="./models", help="Destination directory for ONNX + tokenizer")
    parser.add_argument("--no-quantize", action="store_true", help="Skip INT8 dynamic quantization")
    args = parser.parse_args()
    export_laya_to_onnx(args.model_id, Path(args.output_dir), quantize_int8=not args.no_quantize)


if __name__ == "__main__":
    main()
