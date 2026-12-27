"""Tests for the trainers' PyTorch device selection (cuda > mps > cpu)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from openjarvis.learning.intelligence.orchestrator import (
    _select_torch_device,
    grpo_trainer,
    sft_trainer,
)


@pytest.mark.parametrize("trainer", [sft_trainer, grpo_trainer])
class TestSelectTorchDevice:
    def test_no_torch_returns_none(self, monkeypatch, trainer):
        monkeypatch.setattr(trainer, "HAS_TORCH", False)
        monkeypatch.setattr(trainer, "torch", None)
        assert trainer._select_torch_device() is None

    @pytest.mark.parametrize(
        ("cuda", "mps", "expected"),
        [(True, True, "cuda"), (False, True, "mps"), (False, False, "cpu")],
    )
    def test_device_priority(self, monkeypatch, trainer, cuda, mps, expected):
        torch = SimpleNamespace(
            cuda=SimpleNamespace(is_available=lambda: cuda),
            backends=SimpleNamespace(mps=SimpleNamespace(is_available=lambda: mps)),
            device=lambda name: name,
        )
        monkeypatch.setattr(trainer, "HAS_TORCH", True)
        monkeypatch.setattr(trainer, "torch", torch)
        assert trainer._select_torch_device() == expected


def test_exported_from_orchestrator_init():
    assert callable(_select_torch_device)
