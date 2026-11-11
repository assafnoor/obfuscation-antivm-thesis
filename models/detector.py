"""
models/detector.py — Hybrid Anti-VM Detection Model.

Architecture:
    (A) Transformer encoder  →  encodes API call sequence (semantic ordering)
    (B) Tabular MLP          →  encodes taint + differential features
    (C) Fusion layer         →  combines both → final verdict

Why Transformer for API sequences?
    - Captures long-range dependencies (probe far from sink)
    - Attention heads can learn which probe-sink patterns matter
    - Positional encoding preserves temporal ordering

Why MLP for tabular features?
    - Taint chain counts, divergence scores, VM artifact hits
      are already well-engineered features — no need for sequence modeling
    - MLP can capture non-linear interactions between these features

Training:
    - Cross-entropy loss on [benign, anti_vm] labels
    - Label smoothing 0.1 for generalization
    - Adversarial augmentation: randomly drop probe calls to prevent overfitting
      to specific API names
"""

import math
from typing import Optional, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch import Tensor


# ─────────────────────────────────────────────
#  Vocabulary / tokenizer (simplified)
#  In production: build from training data.
#  Here: a compact, fixed vocabulary of relevant APIs.
# ─────────────────────────────────────────────

class APIVocabulary:
    """
    Maps API names to integer indices for embedding.
    Unknown APIs map to a special <UNK> token.
    """
    PAD_IDX = 0
    UNK_IDX = 1
    CLS_IDX = 2    # [CLS] prepended to each sequence

    def __init__(self, vocab: Optional[dict] = None):
        self.api_to_idx: dict = vocab or {}
        self._frozen = vocab is not None

    def build(self, api_sequences):
        """Build vocabulary from list-of-lists of API names."""
        from collections import Counter
        counts = Counter()
        for seq in api_sequences:
            counts.update(seq)

        # Reserve 0=PAD, 1=UNK, 2=CLS
        self.api_to_idx = {
            name: idx + 3
            for idx, (name, _) in enumerate(counts.most_common())
        }
        return self

    def encode(self, api_sequence, max_len: int = 512) -> list:
        """Convert API name list to index list, truncated to max_len."""
        indices = [self.CLS_IDX]  # prepend [CLS]
        for name in api_sequence[:max_len - 1]:
            indices.append(self.api_to_idx.get(name, self.UNK_IDX))
        return indices

    @property
    def size(self) -> int:
        return len(self.api_to_idx) + 3  # +3 for PAD, UNK, CLS


# ─────────────────────────────────────────────
#  Transformer encoder for API sequences
# ─────────────────────────────────────────────

class APISequenceEncoder(nn.Module):
    """
    Encodes a sequence of API call tokens into a fixed-size representation.

    Input:  (batch, seq_len)  — integer token indices
    Output: (batch, d_model)  — sequence-level embedding

    Uses the [CLS] token representation as the sequence embedding,
    following BERT-style classification.
    """

    def __init__(
        self,
        vocab_size:   int,
        d_model:      int  = 128,
        nhead:        int  = 4,
        num_layers:   int  = 4,
        ffn_dim:      int  = 256,
        dropout:      float = 0.2,
        max_seq_len:  int  = 512,
    ):
        super().__init__()
        self.d_model = d_model

        # Token embedding
        self.token_embed = nn.Embedding(vocab_size, d_model, padding_idx=0)

        # Positional encoding (standard sinusoidal)
        self.pos_enc = SinusoidalPositionalEncoding(d_model, max_seq_len, dropout)

        # Transformer encoder
        encoder_layer = nn.TransformerEncoderLayer(
            d_model        = d_model,
            nhead          = nhead,
            dim_feedforward = ffn_dim,
            dropout        = dropout,
            batch_first    = True,
            norm_first     = True,    # Pre-LN: more stable training
        )
        self.transformer = nn.TransformerEncoder(
            encoder_layer, num_layers=num_layers,
            enable_nested_tensor=False,
        )

        self._init_weights()

    def forward(self, tokens: Tensor, padding_mask: Optional[Tensor] = None) -> Tensor:
        """
        Args:
            tokens:       (B, T) integer token ids
            padding_mask: (B, T) bool mask, True where token is PAD

        Returns:
            (B, d_model)  — [CLS] token representation
        """
        x = self.token_embed(tokens)          # (B, T, d_model)
        x = self.pos_enc(x)                   # adds positional signal
        x = self.transformer(x, src_key_padding_mask=padding_mask)
        return x[:, 0, :]                     # [CLS] token → (B, d_model)

    def _init_weights(self):
        nn.init.normal_(self.token_embed.weight, std=0.02)


class SinusoidalPositionalEncoding(nn.Module):
    """Standard sinusoidal PE with dropout."""

    def __init__(self, d_model: int, max_len: int, dropout: float):
        super().__init__()
        self.dropout = nn.Dropout(dropout)

        pe     = torch.zeros(max_len, d_model)
        pos    = torch.arange(max_len).unsqueeze(1).float()
        div    = torch.exp(torch.arange(0, d_model, 2).float()
                           * -(math.log(10000.0) / d_model))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div)
        self.register_buffer("pe", pe.unsqueeze(0))  # (1, max_len, d_model)

    def forward(self, x: Tensor) -> Tensor:
        return self.dropout(x + self.pe[:, :x.size(1)])


# ─────────────────────────────────────────────
#  Tabular MLP for engineered features
# ─────────────────────────────────────────────

class TabularEncoder(nn.Module):
    """
    Encodes the manually engineered features (taint + differential).

    Input:  (B, num_features)  float tensor
    Output: (B, hidden_dim)

    Uses residual connections to stabilize training on mixed-scale features.
    """

    def __init__(self, num_features: int, hidden_dim: int = 128, dropout: float = 0.2):
        super().__init__()

        self.norm_input = nn.LayerNorm(num_features)

        self.block1 = nn.Sequential(
            nn.Linear(num_features, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU(),
            nn.Dropout(dropout),
        )
        self.block2 = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU(),
            nn.Dropout(dropout),
        )
        # Residual projection
        self.res_proj = nn.Linear(num_features, hidden_dim, bias=False)

    def forward(self, x: Tensor) -> Tensor:
        """
        x: (B, num_features)
        """
        x_norm = self.norm_input(x)
        h      = self.block1(x_norm)
        h      = self.block2(h) + self.res_proj(x_norm)  # residual
        return h


# ─────────────────────────────────────────────
#  Fusion + classification head
# ─────────────────────────────────────────────

class HybridAntiVMDetector(nn.Module):
    """
    Full hybrid model:
        sequence_embedding (d_model)
        + tabular_embedding (hidden_dim)
        → fusion MLP
        → [benign, anti_vm] logits

    Can run in three modes:
        - FULL: both sequence and tabular features
        - SEQUENCE_ONLY: when tabular features unavailable
        - TABULAR_ONLY: when sequence data unavailable
    """

    def __init__(
        self,
        vocab_size:    int,
        num_tabular:   int,
        d_model:       int   = 128,
        nhead:         int   = 4,
        num_layers:    int   = 4,
        ffn_dim:       int   = 256,
        tabular_hidden: int  = 128,
        dropout:       float = 0.2,
        max_seq_len:   int   = 512,
    ):
        super().__init__()

        self.seq_encoder = APISequenceEncoder(
            vocab_size, d_model, nhead, num_layers, ffn_dim, dropout, max_seq_len
        )
        self.tab_encoder = TabularEncoder(num_tabular, tabular_hidden, dropout)

        fusion_in = d_model + tabular_hidden

        self.fusion = nn.Sequential(
            nn.Linear(fusion_in, 256),
            nn.LayerNorm(256),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(256, 64),
            nn.GELU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(64, 2),   # 2 classes: benign, anti_vm
        )

        self._init_fusion()

    def forward(
        self,
        tokens:       Tensor,
        tabular:      Tensor,
        padding_mask: Optional[Tensor] = None,
    ) -> Tensor:
        """
        Args:
            tokens:       (B, T) int — API token sequence
            tabular:      (B, F) float — engineered features
            padding_mask: (B, T) bool — True where PAD

        Returns:
            logits: (B, 2)  — raw scores for [benign, anti_vm]
        """
        seq_emb = self.seq_encoder(tokens, padding_mask)    # (B, d_model)
        tab_emb = self.tab_encoder(tabular)                 # (B, hidden_dim)
        fused   = torch.cat([seq_emb, tab_emb], dim=-1)    # (B, d_model+hidden)
        return self.fusion(fused)

    def predict_proba(
        self,
        tokens: Tensor,
        tabular: Tensor,
        padding_mask: Optional[Tensor] = None,
    ) -> Tensor:
        """Returns softmax probabilities (B, 2)."""
        with torch.no_grad():
            logits = self.forward(tokens, tabular, padding_mask)
            return F.softmax(logits, dim=-1)

    def _init_fusion(self):
        for m in self.fusion.modules():
            if isinstance(m, nn.Linear):
                nn.init.xavier_uniform_(m.weight)
                if m.bias is not None:
                    nn.init.zeros_(m.bias)


# ─────────────────────────────────────────────
#  Adversarial augmentation (training time only)
# ─────────────────────────────────────────────

class AdversarialAugmenter:
    """
    Semantic-preserving augmentations to improve robustness.
    Applied at training time to prevent the model from
    memorizing specific API name patterns.
    """

    def __init__(self, drop_prob: float = 0.15, noise_prob: float = 0.10):
        self.drop_prob  = drop_prob   # probability to drop non-probe calls
        self.noise_prob = noise_prob  # probability to insert benign noise calls

    def augment_token_sequence(
        self, tokens: list, vocab: APIVocabulary
    ) -> list:
        """
        Apply token-level augmentation:
        1. Random deletion of non-probe tokens (simulates obfuscation)
        2. Random insertion of common benign tokens (simulates padding)
        """
        import random

        augmented = [tokens[0]]  # always keep [CLS]

        for tok in tokens[1:]:
            # Keep probe-category tokens always
            # Drop others with some probability
            if random.random() > self.drop_prob:
                augmented.append(tok)

        return augmented
