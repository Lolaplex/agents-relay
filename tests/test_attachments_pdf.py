"""Scanned-PDF rasterization fallback in agents_relay.attachments."""

from __future__ import annotations

from pathlib import Path

import pytest

from agents_relay import attachments


@pytest.fixture()
def pdf(tmp_path: Path) -> Path:
    target = tmp_path / "scan.pdf"
    target.write_bytes(b"%PDF-1.4 fake")
    return target


def _fake_rasterize(monkeypatch, pngs: list[str] | None = None, error: str = ""):
    if error:
        monkeypatch.setattr(attachments, "_rasterize_pdf", lambda p, d, m: ([], error))
    else:
        monkeypatch.setattr(
            attachments, "_rasterize_pdf", lambda p, d, m: (list(pngs or []), "")
        )


def test_text_pdf_not_rasterized(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "Hello world, real text.")
    calls = []
    monkeypatch.setattr(
        attachments, "_rasterize_pdf",
        lambda p, d, m: calls.append(str(p)) or (["x.png"], ""),
    )
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(pdf)], tmp_path, vision_enabled=True,
        endpoint_url="http://localhost:11434/v1", notes=notes)
    assert out == [str(pdf)]
    assert calls == []
    assert notes == []


def test_scanned_pdf_rasterized_remote_privacy(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "   \n ")
    pngs = [str(tmp_path / "scan_p1.png"), str(tmp_path / "scan_p2.png")]
    _fake_rasterize(monkeypatch, pngs)
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(pdf)], tmp_path, vision_enabled=True,
        endpoint_url="https://api.example.test/v1", notes=notes)
    assert out == [str(pdf)] + pngs
    assert len(notes) == 1
    assert "leave this machine" in notes[0]
    assert "configured model provider" in notes[0]
    assert "scan.pdf" in notes[0]
    assert "2 page(s)" in notes[0]


def test_scanned_pdf_local_endpoint_disclosure(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "")
    pngs = [str(tmp_path / "scan_p1.png")]
    _fake_rasterize(monkeypatch, pngs)
    notes: list[str] = []
    for endpoint in ("http://localhost:11434/v1", "http://127.0.0.1:8080", "http://[::1]:9000/v1"):
        notes.clear()
        attachments.expand_scanned_pdfs(
            [str(pdf)], tmp_path, vision_enabled=True,
            endpoint_url=endpoint, notes=notes)
        assert len(notes) == 1
        assert "stay on this machine" in notes[0]
        assert "leave this machine" not in notes[0]


def test_missing_rasterizer_loud_notice(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "")
    _fake_rasterize(monkeypatch, error="agents-terminal pdfimage rasterizer is not installed")
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(pdf)], tmp_path, vision_enabled=True,
        endpoint_url="https://api.example.test/v1", notes=notes)
    assert out == [str(pdf)]  # no phantom images appended
    assert len(notes) == 1
    assert notes[0].startswith(attachments.SCANNED_PDF_UNAVAILABLE_PREFIX)
    assert "not installed" in notes[0]
    assert "nothing of this file" in notes[0]


def test_vision_disabled_skips_everything(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "")
    calls = []
    monkeypatch.setattr(
        attachments, "_rasterize_pdf",
        lambda p, d, m: calls.append(1) or (["x.png"], ""),
    )
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(pdf)], tmp_path, vision_enabled=False, notes=notes)
    assert out == [str(pdf)]
    assert calls == []
    assert notes == []


def test_extractor_unavailable_skips(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: None)
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(pdf)], tmp_path, vision_enabled=True,
        endpoint_url="https://api.example.test/v1", notes=notes)
    assert out == [str(pdf)]
    assert notes == []


def test_non_pdf_untouched(monkeypatch, tmp_path):
    img = tmp_path / "pic.png"
    img.write_bytes(b"\x89PNG")
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs(
        [str(img)], tmp_path, vision_enabled=True,
        endpoint_url="http://localhost:1", notes=notes)
    assert out == [str(img)]
    assert notes == []


def test_more_pages_than_shown_are_mentioned(monkeypatch, tmp_path, pdf):
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "")
    monkeypatch.setattr(attachments, "_rasterize_pdf", lambda p, d, m: ([f"p{i}.png" for i in range(m)], ""))
    notes: list[str] = []
    out = attachments.expand_scanned_pdfs([str(pdf)], tmp_path, vision_enabled=True, max_pages=3, notes=notes)
    assert len(out) == 1 + 3
    assert "only the first 3" in notes[-1]


@pytest.mark.parametrize("sees_images", [True, False])
def test_the_model_of_the_turn_decides_about_scans(monkeypatch, tmp_path, sees_images):
    work = tmp_path / "work"
    work.mkdir()
    scan = work / "scan.pdf"
    scan.write_bytes(b"%PDF-1.4 fake")
    asked = []
    monkeypatch.setattr(attachments, "_trust_roots", lambda *_a: [tmp_path])
    monkeypatch.setattr(attachments, "_pdf_text", lambda p: "")
    monkeypatch.setattr(attachments, "_rasterize_pdf", lambda p, d, m: (["p1.png"], ""))
    monkeypatch.setattr(attachments, "vision_active", lambda _c, provider, **_k: asked.append(provider) or sees_images)
    done = attachments.prepare_turn_files([str(scan)], config=None, workdir=str(work), provider="some.model")
    assert asked == ["some.model"]
    assert ("p1.png" in done.paths) is sees_images
