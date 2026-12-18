"""Registri mesin analisis. CodeBERT dipakai bila model hasil fine-tuning tersedia; bila tidak, heuristik (cadangan)."""
from pathlib import Path

from . import heuristic
from .config import MODEL_DIR
from .preprocess import estimate_tokens


class HeuristicEngine:
    name = "Heuristik source-sink (cadangan)"
    fallback = True

    def prepare(self, text):
        t = estimate_tokens(text)
        return t["total"], t["truncated"], (text[: t["cut"]] if t["truncated"] else text)

    def classify(self, text):
        r = heuristic.analyze(text)
        return {"label": r["label"], "conf": r["conf"], "ev": r["ev"], "why": r["why"]}


class CodeBertEngine:
    name = "CodeBERT (fine-tuned)"
    fallback = False

    def __init__(self, model_dir: Path):
        import json

        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(str(model_dir))
        self.model = AutoModelForSequenceClassification.from_pretrained(str(model_dir)).eval()
        lab = json.load(open(Path(model_dir) / "labels.json", encoding="utf-8"))
        self.labels = {int(k): v for k, v in lab.items()}

    def prepare(self, text):
        n = len(self.tok(text, add_special_tokens=False, truncation=False)["input_ids"])
        return n, n > 510, text  # pemotongan dilakukan tokenizer saat inferensi

    def classify(self, text):
        x = self.tok(text, truncation=True, max_length=512, return_tensors="pt")
        with self.torch.no_grad():
            p = self.torch.softmax(self.model(**x).logits, dim=-1)[0]
        i = int(p.argmax())
        label = self.labels[i]
        ev, why = [], []
        if label != "aman":  # CodeBERT hanya memberi label; lokasi dicari alur pemindaian
            ev = heuristic.locate_sinks(text)  # kosong bila tidak ada pola sink: jangan menyorot baris sembarang
            why = ["Unit kode diklasifikasikan oleh CodeBERT; baris bukti adalah kandidat sink hasil pemindaian."]
        return {"label": label, "conf": float(p[i]), "ev": ev, "why": why, "model": True}


_cache = {}


def get_engine(force: str | None = None):
    """force: 'heuristik' memaksa mesin cadangan. Galat memuat model tercatat dan sistem jatuh ke heuristik."""
    if force != "heuristik" and (Path(MODEL_DIR) / "config.json").exists():
        if "cb" not in _cache:
            try:
                _cache["cb"] = CodeBertEngine(MODEL_DIR)
            except Exception as e:  # torch/transformers belum terpasang, bobot rusak, dll.
                _cache["cb"] = None
                _cache["err"] = repr(e)
        if _cache["cb"]:
            return _cache["cb"]
    return HeuristicEngine()


def engine_status():
    eng = get_engine()
    return {"aktif": eng.name, "cadangan": eng.fallback, "model_dir": str(MODEL_DIR),
            "model_ditemukan": (Path(MODEL_DIR) / "config.json").exists(), "galat_muat": _cache.get("err", "")}
