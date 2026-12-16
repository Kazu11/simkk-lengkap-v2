"""Menguji jalur pemuatan CodeBERT dengan model RoBERTa mini berbobot ACAK (bukan hasil fine-tuning).
Yang diuji: format folder model (config, tokenizer, labels.json), pemetaan label, pemotongan 512 token, dan integrasi ke pemindaian.
Prediksi model acak tidak bermakna dan tidak dipakai sebagai bukti kinerja."""
import json

import pytest

torch = pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")

from conftest import VULN, buat_proyek, login, write_repo  # noqa: E402


@pytest.fixture(scope="module")
def model_dir(tmp_path_factory):
    from tokenizers import ByteLevelBPETokenizer
    d = tmp_path_factory.mktemp("m")
    corpus = d / "c.txt"
    corpus.write_text("\n".join(VULN.values()) * 3)
    bt = ByteLevelBPETokenizer()
    bt.train([str(corpus)], vocab_size=400, min_frequency=1, special_tokens=["<s>", "<pad>", "</s>", "<unk>", "<mask>"])
    out = d / "codebert-simkk"
    out.mkdir()
    tok = transformers.PreTrainedTokenizerFast(tokenizer_object=bt._tokenizer, bos_token="<s>", eos_token="</s>", pad_token="<pad>",
                                               unk_token="<unk>", mask_token="<mask>", cls_token="<s>", sep_token="</s>")
    tok.save_pretrained(str(out))
    cfg = transformers.RobertaConfig(vocab_size=len(tok), hidden_size=32, num_hidden_layers=1, num_attention_heads=2,
                                     intermediate_size=64, max_position_embeddings=514, num_labels=3, pad_token_id=tok.pad_token_id)
    torch.manual_seed(0)
    transformers.RobertaForSequenceClassification(cfg).save_pretrained(str(out))
    json.dump({0: "aman", 1: "sqli", 2: "xss"}, open(out / "labels.json", "w"))
    return out


def test_engine_memuat_dan_mengklasifikasi(model_dir):
    from app.engines import CodeBertEngine
    e = CodeBertEngine(model_dir)
    r = e.classify(VULN["app/Http/Controllers/ProductController.php"])
    assert r["label"] in ("aman", "sqli", "xss") and 0 < r["conf"] <= 1
    if r["label"] != "aman":
        assert r["ev"] and r["why"]
    panjang = "".join(f"$v{i} = {i * 7919 % 1000}; " for i in range(1500))
    n, trunc, _ = e.prepare(panjang)
    assert trunc is True and n > 510
    assert e.classify(panjang)["conf"] > 0       # teks panjang tidak membuat galat (dipotong tokenizer)


def test_pemindaian_memakai_codebert_bila_model_ada(model_dir, monkeypatch, tmp_path, client):
    from app import config, engines
    monkeypatch.setattr(engines, "MODEL_DIR", model_dir)
    monkeypatch.setattr(config, "MODEL_DIR", model_dir)
    engines._cache.clear()
    write_repo(tmp_path, VULN)
    adm = login(client)
    pid = buat_proyek(client, adm, tmp_path, token="tok-cb-123456")
    r = client.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer tok-cb-123456"}).json()
    assert r["mesin"] == "CodeBERT (fine-tuned)" and r["cadangan"] is False and r["unit"] >= 3
    # proyek dipaksa heuristik tetap memakai heuristik
    client.patch(f"/api/projects/{pid}", json={"mesin": "heuristik"}, headers=adm)
    assert client.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer tok-cb-123456"}).json()["cadangan"] is True
    engines._cache.clear()


def test_model_rusak_jatuh_ke_heuristik(tmp_path, monkeypatch):
    from app import engines
    (tmp_path / "config.json").write_text("{bukan json")
    monkeypatch.setattr(engines, "MODEL_DIR", tmp_path)
    engines._cache.clear()
    assert engines.get_engine().fallback is True and engines.engine_status()["galat_muat"]
    engines._cache.clear()
