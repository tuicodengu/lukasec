"""Local Transformers/PEFT analyzer for a Qwen base model plus LoRA adapter."""
from __future__ import annotations

import json
import os
from pathlib import Path

from ai_core.egress import validate_capture_egress
from ai_core.input import validate_ai_input
from ai_core.interface import AIAnalyzer
from ai_core.prompt import ASSESSMENT_SYSTEM
from ai_core.decision import task, assemble, grounded_alternatives
from ai_core.providers.structured_output import decision_processor
from knowledge_base.retriever import retrieve_knowledge
from processing.validate_ai_output import validate_ai_output
from processing.technical_rules import profiles

TRAINED_FIELDS = {"security_protocol", "wpa_version", "wpa_pairwise_ciphers", "wpa_group_cipher",
                  "akm_suites", "pairwise_ciphers", "group_cipher", "pmf_capable", "pmf_required",
                  "wps_advertisement", "privacy", "rsn_version"}
SHORT_KNOWLEDGE = {
    "wifi.pmf": "Check advertised WPA2 PMF capability. An explicit false differs from a missing value. WPA3-only requires capable and required bits. Transition mode distinguishes capability from requirement.",
    "wifi.wpa2_personal": "An RSN PSK advertisement is consistent with WPA2-Personal. Check data ciphers and PMF capability separately. WPS advertisements do not establish risk.",
    "wifi.wpa2_enterprise": "WPA2 PMF is optional. Client trust configuration cannot be inferred from advertisements.",
    "wifi.wpa3_personal": "For a supported WPA3-only profile PMF must be capable and required. State any uncertainty about the profile.",
    "wifi.transition": "PSK and SAE can be offered together. In transition mode PMF capability is expected, requirement may be false.",
    "wifi.wps": "Decoded WPS attributes establish advertisement only. They do not establish registrar state, PIN state, exploitability or disabled WPS.",
    "wifi.wpa": "WPA/TKIP are legacy suites. Report only decoded values and assess the applicable advertised profile.",
    "wifi.cipher": "CCMP-128 and GCMP are modern ciphers. WEP and TKIP are legacy data ciphers. Distinguish them by the decoded names.",
    "wifi.akm": "AKM suites describe advertised authentication options, not credential quality or successful client negotiation.",
    "assessment.risk_uncertainty": "Risk depends on supported configuration findings and stated scope. Use INSUFFICIENT_EVIDENCE when evidence does not support a rating.",
    "evidence.passive_capture": "Passive advertisements describe the AP only. They do not prove client negotiation, credential quality, WPS PIN state, firmware, or attacks.",
}


def training_compatible_payload(evidence: dict, knowledge: list[dict]) -> dict:
    """Project the app envelope to the advertisement-only shape used for QLoRA."""
    context = evidence.get("assessment_context", {})
    if (context.get("scope") != "advertisement_only" or evidence.get("connected")
            or evidence.get("observations", {}).get("connection_events")
            or context.get("capture_profile") == "advanced_passive"):
        raise ValueError("This QLoRA adapter was trained for advertisement-only assessments. Advanced Passive events and Connected evidence require a separately trained adapter; use the configured OpenAI-compatible provider for those profiles.")
    variants = []
    knowledge_ids = {"evidence.passive_capture", "assessment.risk_uncertainty"}
    for variant in evidence.get("advertised_security", []):
        source_features = variant.get("features", {})
        features = {key: value for key, value in source_features.items() if key in TRAINED_FIELDS}
        variants.append({"evidence_id": variant["evidence_id"], "features": features})
        knowledge_ids.update(profiles(features))
        known = {key for key, value in source_features.items()
                 if value.get("status") == "known" and value.get("value") is not None}
        if known & {"pmf_capable", "pmf_required"}: knowledge_ids.add("wifi.pmf")
        if "wps_advertisement" in known: knowledge_ids.add("wifi.wps")
        if known & {"wpa_version", "wpa_pairwise_ciphers", "wpa_group_cipher"}: knowledge_ids.add("wifi.wpa")
        if "akm_suites" in known: knowledge_ids.add("wifi.akm")
        if "rsn_version" in known: knowledge_ids.add("wifi.rsn")
        if known & {"pairwise_ciphers", "group_cipher", "wpa_pairwise_ciphers", "wpa_group_cipher"}: knowledge_ids.add("wifi.cipher")
    catalog = {item["knowledge_id"]: item for item in knowledge}
    missing = knowledge_ids - catalog.keys()
    if missing:
        raise ValueError("Required trusted Knowledge is missing for the QLoRA prompt: " + ", ".join(sorted(missing)))
    short_knowledge = [{"knowledge_id": key, "topic": catalog[key]["topic"],
                       "content": SHORT_KNOWLEDGE.get(key, catalog[key]["content"][:320]),
                       "sources": [{"id": source["id"]} for source in catalog[key]["sources"]]}
                      for key in sorted(knowledge_ids)]
    methodology = context.get("methodology", {})
    return {"evidence": {"assessment_id": evidence["assessment_id"], "scope": "advertised_wifi",
                          "advertised_security": variants,
                          "conflicting_evidence": bool(evidence.get("conflicting_evidence"))},
            "knowledge": short_knowledge,
            "methodology": {"version": methodology.get("version"),
                            "risk_levels": methodology.get("risk_levels", {}),
                            "abstention": methodology.get("abstention", "")}}


def local_advertisement_payload(evidence, knowledge):
    """Select only AP advertisements from an already validated assessment.

    The archive and its acquisition profile stay intact. No management events,
    client observations, connection details or raw frames enter the LoRA prompt.
    """
    variants = evidence.get("advertised_security")
    if not variants or evidence.get("assessment_mode") == "connected_only":
        raise ValueError("Không có bản tin quảng bá Wi-Fi để Qwen phân tích. Hãy chọn bản ghi có Beacon.")
    subset = {
        "assessment_id": evidence["assessment_id"],
        "assessment_context": {"scope": "advertisement_only",
                               "methodology": evidence["assessment_context"]["methodology"]},
        "advertised_security": variants,
        "conflicting_evidence": evidence.get("conflicting_evidence", []),
    }
    return training_compatible_payload(subset, knowledge)


class LocalQwenAnalyzer(AIAnalyzer):
    """Load the configured local checkpoint and adapter on first analysis."""

    def __init__(self, base_model: str | Path, adapter: str | Path, *, max_new_tokens: int = 1024,
                 prompt_mode: str = "training_compatible"):
        self.base_model = str(base_model)
        self.adapter = str(adapter)
        self.max_new_tokens = int(max_new_tokens)
        if prompt_mode not in {"full_envelope", "training_compatible"}:
            raise ValueError("prompt_mode must be full_envelope or training_compatible")
        self.prompt_mode = prompt_mode
        if not self.base_model or not self.adapter:
            raise ValueError("Set SECURE_WAVE_QWEN_BASE_MODEL and SECURE_WAVE_QWEN_ADAPTER first.")
        if self.max_new_tokens < 128 or self.max_new_tokens > 8192:
            raise ValueError("SECURE_WAVE_QWEN_MAX_NEW_TOKENS must be between 128 and 8192.")
        if Path(self.base_model).exists() is False and "/" not in self.base_model:
            raise ValueError(f"Qwen base model path does not exist: {self.base_model}")
        if not Path(self.adapter).is_dir():
            raise ValueError(f"Qwen LoRA adapter directory does not exist: {self.adapter}")
        self.adapter_layers = 0
        self._model = None
        self._tokenizer = None
        self.last_raw_output = None
        self.last_input_tokens = 0
        self.last_output_tokens = 0
        self.last_json_valid = False
        self.last_contract_valid = False

    @classmethod
    def from_environment(cls):
        return cls(os.environ.get("SECURE_WAVE_QWEN_BASE_MODEL", ""),
                   os.environ.get("SECURE_WAVE_QWEN_ADAPTER", ""),
                   max_new_tokens=int(os.environ.get("SECURE_WAVE_QWEN_MAX_NEW_TOKENS", "1024")))

    @property
    def device_label(self):
        if self._model is not None:
            return "GPU" if self._model.device.type == "cuda" else "CPU"
        return "GPU" if os.getenv("SECURE_WAVE_RUNTIME") == "cuda" else "CPU"

    def _load(self):
        if self._model is not None:
            return
        try:
            import torch
            from peft import PeftModel
            from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        except ImportError as exc:
            raise RuntimeError("Local Qwen dependencies are missing. Install requirements-ai-local.txt in the active environment.") from exc
        use_cuda = (os.getenv("SECURE_WAVE_DEVICE", "auto").lower() != "cpu"
                    and torch.cuda.is_available()
                    and torch.cuda.is_bf16_supported(including_emulation=False)
                    and torch.cuda.mem_get_info()[0] >= 3 * 1024**3)
        try:
            # CPU is the native Transformers default. Avoid creating hf_device_map,
            # which otherwise makes PEFT estimate a second placement after loading.
            options = {"dtype": torch.float32}
            if not use_cuda:
                import psutil
                if psutil.virtual_memory().available < 8 * 1024**3:
                    raise RuntimeError("Qwen requires about 8 GB of free RAM.")
            if use_cuda:
                options = {"device_map": {"": 0}, "dtype": torch.bfloat16}
                if torch.cuda.mem_get_info()[0] < 4608 * 1024**2:
                    options["quantization_config"] = BitsAndBytesConfig(
                        load_in_4bit=True, bnb_4bit_quant_type="nf4",
                        bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=torch.bfloat16)
            tokenizer = AutoTokenizer.from_pretrained(self.base_model, local_files_only=True)
            if tokenizer.pad_token_id is None:
                tokenizer.pad_token = tokenizer.eos_token
            model = AutoModelForCausalLM.from_pretrained(
                self.base_model, local_files_only=True, attn_implementation="sdpa", **options)
            adapted = PeftModel.from_pretrained(
                model, self.adapter, local_files_only=True, device_map={"": 0 if use_cuda else "cpu"})
            adapted.eval()
            status = adapted.get_model_status()
            if (status.enabled is not True or status.active_adapters != ["default"]
                    or status.peft_types.get("default") != "LORA" or not status.num_adapter_layers):
                raise RuntimeError("Could not confirm that the LoRA adapter is active.")
            self.adapter_layers = status.num_adapter_layers
            self._tokenizer, self._model = tokenizer, adapted
        except Exception as exc:
            raise RuntimeError(f"Could not load local Qwen base model or LoRA adapter: {exc}") from exc

    def analyze(self, evidence: dict, knowledge: list[dict], *, cancel=None, report=None) -> dict:
        def checkpoint(message):
            if cancel is not None and cancel.is_set():
                raise InterruptedError("AI analysis cancelled.")
            if report:
                report(message)

        payload = {"evidence": evidence, "knowledge": knowledge}
        validate_ai_input(payload, require_context=True)
        validate_capture_egress(evidence)
        if knowledge != retrieve_knowledge(evidence):
            raise ValueError("Review and refresh trusted Knowledge before submitting")
        if not evidence.get("advertised_security") or evidence.get("assessment_mode") == "connected_only":
            raise ValueError("Local LoRA requires advertisement evidence. Connection-only records are viewable without AI.")
        model_payload, spec = task(evidence, knowledge)
        checkpoint("Loading Qwen and the LoRA adapter…" if self._model is None else "Preparing scoped assessment…")
        self._load()
        checkpoint("Qwen is reviewing the advertised link on " + self.device_label)
        def generate(model_payload, spec, system):
            try:
                return self._generate(model_payload, spec, system, cancel)
            except Exception as exc:
                raise RuntimeError(f"Local Qwen inference failed: {exc}") from exc
        self.last_json_valid = self.last_contract_valid = False
        raw = generate(model_payload, spec, ASSESSMENT_SYSTEM)
        checkpoint("Checking source references and risk conditions…")
        self.last_raw_output = raw
        try:
            decision = json.loads(raw)
            self.last_json_valid = True
            try:
                result = assemble(evidence, knowledge, decision, "Qwen3-1.7B-LoRA")
            except ValueError as exc:
                if str(exc) != "Unsupported model synthesis":
                    raise
                # Keep the scenario unchanged. Do not accept the rejected sentence.
                checkpoint("Checking the explanation against the evidence…")
                from processing.scoped_assessment import mechanism_ledger
                choices = grounded_alternatives(mechanism_ledger(evidence), decision["scenario"])
                revised = generate({"facts":model_payload["evidence"], "scenario":decision["scenario"],
                                    "sentences":choices},
                                   {"type":"object","additionalProperties":False, "required":["synthesis"],
                                    "properties":{"synthesis":{"enum":choices}}},
                                   "Select the most informative supported sentence. Copy it as synthesis.")
                checkpoint("Validating the selected evidence statement…")
                replacement = json.loads(revised)
                if set(replacement) != {"synthesis"} or replacement["synthesis"] not in choices:
                    raise ValueError("Invalid extractive response")
                decision.update(replacement)
                result = assemble(evidence, knowledge, decision, "Qwen3-1.7B-LoRA")
            validate_ai_output(result, evidence, knowledge)
        except Exception as exc:
            raise ValueError(f"Qwen response failed validation · {str(exc)[:240]}") from exc
        self.last_contract_valid = True
        return result

    def _generate(self, model_payload, spec, system, cancel):
        if self._model is not None:
            prompt = self._tokenizer.apply_chat_template(
                [{"role": "system", "content": system},
                 {"role": "user", "content": json.dumps(model_payload, ensure_ascii=False, separators=(",", ":"))}],
                tokenize=True, add_generation_prompt=True, enable_thinking=False)
            import torch
            input_ids = torch.tensor([prompt], dtype=torch.long, device=self._model.device)
            generation_options = {"logits_processor": [
                decision_processor(self._tokenizer, self._model.config.vocab_size, spec)]}
            if cancel is not None:
                from transformers import StoppingCriteria, StoppingCriteriaList

                class Cancelled(StoppingCriteria):
                    def __call__(self, input_ids, scores, **kwargs):
                        return cancel.is_set()

                generation_options["stopping_criteria"] = StoppingCriteriaList([Cancelled()])
            with torch.inference_mode():
                generated = self._model.generate(
                    **generation_options, input_ids=input_ids, attention_mask=torch.ones_like(input_ids),
                    max_new_tokens=self.max_new_tokens, do_sample=False, use_cache=True,
                    pad_token_id=self._tokenizer.pad_token_id, eos_token_id=self._tokenizer.eos_token_id)
            raw = self._tokenizer.decode(generated[0, input_ids.shape[1]:], skip_special_tokens=True)
            self.last_input_tokens = int(input_ids.shape[1])
            self.last_output_tokens = int(generated.shape[1] - input_ids.shape[1])
            return raw
        raise RuntimeError("Model unavailable")
