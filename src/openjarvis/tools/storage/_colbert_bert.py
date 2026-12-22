"""Load standard BERT ColBERT checkpoints on Transformers 5.

The published colbert-ai checkpoint wrapper predates the Transformers 5
model initialization contract. Use the library's query/document tokenizers
with a native Transformers loader and the checkpoint's trained projection.
"""

from __future__ import annotations

import string

import torch
from colbert.infra import ColBERTConfig
from colbert.modeling.tokenization.doc_tokenization import DocTokenizer
from colbert.modeling.tokenization.query_tokenization import QueryTokenizer
from transformers import AutoConfig, BertConfig, BertModel, BertPreTrainedModel


class _ProjectedBert(BertPreTrainedModel):
    """Match the official checkpoint's BERT and projection weight names."""

    def __init__(self, config: BertConfig, *, output_dim: int) -> None:
        super().__init__(config)
        self.bert = BertModel(config)
        self.linear = torch.nn.Linear(config.hidden_size, output_dim, bias=False)
        self.post_init()

    def forward(
        self, input_ids: torch.Tensor, attention_mask: torch.Tensor
    ) -> torch.Tensor:
        hidden = self.bert(input_ids=input_ids, attention_mask=attention_mask)
        return torch.nn.functional.normalize(
            self.linear(hidden.last_hidden_state), dim=-1
        )


class BertColbertCheckpoint:
    """Inference-only adapter for standard BERT ColBERT safetensors."""

    def __init__(self, name: str, *, device: str) -> None:
        config = AutoConfig.from_pretrained(name, trust_remote_code=False)
        if not isinstance(config, BertConfig) or getattr(config, "auto_map", None):
            raise ValueError(
                "Transformers 5 ColBERT requires a standard BERT checkpoint."
            )
        config_colbert = ColBERTConfig.load_from_checkpoint(name)
        if config_colbert is None:
            raise ValueError(
                "ColBERT checkpoint metadata (artifact.metadata) is required."
            )
        config_colbert.configure(
            checkpoint=name,
            doc_maxlen=min(512, config.max_position_embeddings),
            query_maxlen=min(64, config.max_position_embeddings),
        )
        model, loading_info = _ProjectedBert.from_pretrained(
            name,
            config=config,
            output_dim=config_colbert.dim,
            use_safetensors=True,
            output_loading_info=True,
        )
        if loading_info["missing_keys"] or loading_info["mismatched_keys"]:
            raise ValueError(
                "ColBERT checkpoint is missing compatible BERT or projection weights."
            )
        self._model = model.to(device).eval()
        self._device = device
        self._query = QueryTokenizer(config_colbert, verbose=0)
        self._document = DocTokenizer(config_colbert)
        tokenizer = self._document.tok
        self._pad = tokenizer.pad_token_id
        self._punctuation = (
            tuple(
                token_ids[0]
                for mark in string.punctuation
                if (token_ids := tokenizer.encode(mark, add_special_tokens=False))
            )
            if config_colbert.mask_punctuation
            else ()
        )

    @torch.inference_mode()
    def encode(self, text: str, *, document: bool = False) -> torch.Tensor:
        tokenizer = self._document if document else self._query
        ids, attention = tokenizer.tensorize([text])
        ids = ids.to(self._device)
        values = self._model(ids, attention.to(self._device))[0]
        keep = ids[0].ne(self._pad)
        if document:
            for token_id in self._punctuation:
                keep &= ids[0].ne(token_id)
            return values[keep]
        return values.masked_fill(~keep.unsqueeze(-1), 0)
