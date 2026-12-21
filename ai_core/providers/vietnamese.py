"""Short, grounded Vietnamese explanations. No identifiers or user input enter this prompt."""
import hashlib
import re

from processing.advertisement_review import Review

SYSTEM_VI = ("Viết lại hai câu mẫu bằng tiếng Việt dễ hiểu và đúng nghĩa. Giữ nguyên các tên kỹ thuật. "
             "Không tự thêm nhận định. Không thêm tiêu đề.")


def explanation_seed(review: Review):
    # Use only fixed language from the rule engine. No captured strings, model prose
    # or router declarations are passed to Qwen in this second step.
    if review.reasons:
        return review.reasons[0].split(" · ", 1)[1] + " " + review.actions[0]
    if review.missing:
        return ("Dữ liệu thiếu thông số cần thiết để đánh giá cấu hình. "
                "Hãy đối chiếu cấu hình trên bộ định tuyến trước khi kết luận.")
    if any(note.startswith("WIFI-WPS-002") for note in review.notes):
        return ("Mạng quảng bá WPS, nhưng bản tin này không cho biết trạng thái PIN. "
                "Hãy kiểm tra cài đặt WPS trên bộ định tuyến và tắt nếu không dùng.")
    return ("Chưa phát hiện vi phạm trong các thông số đã kiểm tra. "
            "Hãy duy trì cấu hình hiện tại và kiểm tra định kỳ các bản cập nhật của bộ định tuyến.")


def seed_id(seed):
    return hashlib.sha256((SYSTEM_VI + "\n" + seed).encode()).hexdigest()


def usable_explanation(seed, text):
    if not isinstance(text, str) or not 45 <= len(text) <= 420:
        return False
    words = lambda s: set(re.findall(r"\w+", s.casefold()))
    expected, actual = words(seed), words(text)
    if not {"thiết", "kiểm", "tuyến", "quản"} & actual or len(actual & expected) < 0.68 * len(expected):
        return False
    if len(re.findall(r"[.!?]", text)) != 2 or not text.endswith("."):
        return False
    if any(key in text.casefold() for key in ("tấn công", "mật khẩu", "an toàn", "lỗ hổng", "rủi ro", "http:", "https:")):
        return False
    if any(w not in expected for w in actual if any(c.isdigit() for c in w)):
        return False
    for term in ("wpa1", "wpa2", "wpa3", "pmf", "wps", "pin", "tkip", "wep40", "wep104", "http", "https",
                 "bật", "tắt", "thiếu", "chưa", "không", "quảng bá"):
        pattern = r"\b" + re.escape(term) + r"\b"
        if bool(re.search(pattern, seed.lower())) != bool(re.search(pattern, text.lower())):
            return False
    return True


def explain(provider, review, cancel=None):
    import torch
    from transformers import StoppingCriteria, StoppingCriteriaList
    seed = explanation_seed(review)
    if cancel is not None and cancel.is_set():
        raise InterruptedError
    provider._load()
    tokenizer, model = provider._tokenizer, provider._model
    prompt = tokenizer.apply_chat_template(
        [{"role": "system", "content": SYSTEM_VI}, {"role": "user", "content": seed}],
        tokenize=True, add_generation_prompt=True, enable_thinking=False)
    x = torch.tensor([prompt], dtype=torch.long, device=model.device)

    class Stop(StoppingCriteria):
        def __call__(self, input_ids, scores, **kwargs):
            return cancel is not None and cancel.is_set()

    with torch.inference_mode():
        generated = model.generate(input_ids=x, attention_mask=torch.ones_like(x), max_new_tokens=140,
                                   do_sample=False, use_cache=True, pad_token_id=tokenizer.pad_token_id,
                                   eos_token_id=tokenizer.eos_token_id, stopping_criteria=StoppingCriteriaList([Stop()]))
    if cancel is not None and cancel.is_set():
        raise InterruptedError
    text = " ".join(tokenizer.decode(generated[0, len(prompt):], skip_special_tokens=True).split())
    if usable_explanation(seed, text):
        return {"seed": seed_id(seed), "text": text, "model": "Qwen3-1.7B-LoRA"}
    return None
