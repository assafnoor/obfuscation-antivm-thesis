"""PyTorch architectures used in Laboratory Work 8."""
import torch
from torch import nn
from torch.nn import functional as F
from torch.nn.utils.rnn import pack_padded_sequence, pad_packed_sequence

class EventSemanticEmbedding(nn.Module):
    """Average trainable word embeddings for event name/category/description tokens."""
    def __init__(self, description_ids, word_vocab_size, embedding_dim=48):
        super().__init__()
        self.embedding = nn.Embedding(word_vocab_size, embedding_dim, padding_idx=0)
        self.register_buffer("description_ids", torch.as_tensor(description_ids, dtype=torch.long))

    def forward(self, event_ids):
        words = self.description_ids[event_ids]
        vectors = self.embedding(words)
        mask = words.ne(0).unsqueeze(-1)
        summed = (vectors * mask).sum(dim=-2)
        count = mask.sum(dim=-2).clamp_min(1)
        return summed / count

class DeepLogLSTM(nn.Module):
    """DeepLog-style next-event prediction with a unidirectional LSTM."""
    def __init__(self, vocab_size, embedding_dim=48, hidden_dim=64, layers=1):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        self.lstm = nn.LSTM(embedding_dim, hidden_dim, num_layers=layers, batch_first=True)
        self.output = nn.Linear(hidden_dim, vocab_size)

    def forward(self, event_ids):
        hidden, _ = self.lstm(self.embedding(event_ids))
        return self.output(hidden)

class LogAnomalyLSTM(nn.Module):
    """LogAnomaly-inspired dual stream: semantic event vectors + prefix counts."""
    def __init__(self, vocab_size, description_ids, word_vocab_size,
                 embedding_dim=48, hidden_dim=64):
        super().__init__()
        self.vocab_size = vocab_size
        self.semantic = EventSemanticEmbedding(description_ids, word_vocab_size, embedding_dim)
        self.count_projection = nn.Sequential(
            nn.Linear(vocab_size, embedding_dim), nn.Tanh(),
            nn.Linear(embedding_dim, embedding_dim),
        )
        self.lstm = nn.LSTM(embedding_dim * 2, hidden_dim, batch_first=True)
        self.output = nn.Linear(hidden_dim, vocab_size)

    def forward(self, event_ids):
        one_hot = F.one_hot(event_ids, num_classes=self.vocab_size).float()
        one_hot[:, :, 0] = 0.0
        prefix_counts = one_hot.cumsum(dim=1)
        lengths = prefix_counts.sum(dim=-1, keepdim=True).clamp_min(1.0)
        prefix_counts = prefix_counts / lengths
        semantic = self.semantic(event_ids)
        quantitative = self.count_projection(prefix_counts)
        hidden, _ = self.lstm(torch.cat([semantic, quantitative], dim=-1))
        return self.output(hidden)

class LogBERT(nn.Module):
    """Bidirectional Transformer encoder for masked event prediction."""
    def __init__(self, vocab_size, max_length=64, embedding_dim=64,
                 heads=4, layers=2, feedforward_dim=128, dropout=0.1):
        super().__init__()
        if embedding_dim % heads:
            raise ValueError("embedding_dim must be divisible by attention heads")
        self.event_embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        self.position_embedding = nn.Embedding(max_length, embedding_dim)
        block = nn.TransformerEncoderLayer(
            d_model=embedding_dim, nhead=heads, dim_feedforward=feedforward_dim,
            dropout=dropout, batch_first=True, norm_first=True, activation="gelu",
        )
        self.encoder = nn.TransformerEncoder(block, num_layers=layers)
        self.norm = nn.LayerNorm(embedding_dim)
        self.mlm_head = nn.Linear(embedding_dim, vocab_size)
        self.max_length = max_length

    def encode(self, event_ids):
        batch, steps = event_ids.shape
        if steps > self.max_length:
            raise ValueError("sequence length exceeds configured maximum")
        positions = torch.arange(steps, device=event_ids.device).unsqueeze(0)
        hidden = self.event_embedding(event_ids) + self.position_embedding(positions)
        padding = event_ids.eq(0)
        encoded = self.norm(self.encoder(hidden, src_key_padding_mask=padding))
        valid = (~padding).unsqueeze(-1)
        pooled = (encoded * valid).sum(dim=1) / valid.sum(dim=1).clamp_min(1)
        return encoded, pooled

    def forward(self, event_ids):
        encoded, pooled = self.encode(event_ids)
        return self.mlm_head(encoded), pooled

class TemporalAttention(nn.Module):
    def __init__(self, input_dim, attention_dim=None):
        super().__init__()
        attention_dim = attention_dim or input_dim
        self.projection = nn.Linear(input_dim, attention_dim)
        self.context = nn.Linear(attention_dim, 1, bias=False)

    def forward(self, sequence_output, valid_mask):
        scores = self.context(torch.tanh(self.projection(sequence_output))).squeeze(-1)
        scores = scores.masked_fill(~valid_mask, -1.0e9)
        weights = torch.softmax(scores, dim=1)
        pooled = torch.sum(sequence_output * weights.unsqueeze(-1), dim=1)
        return pooled, weights

class PLELogGRUAttention(nn.Module):
    """PLELog-inspired semantic GRU with temporal attention for sequence labels."""
    def __init__(self, description_ids, word_vocab_size, num_classes=2,
                 embedding_dim=48, hidden_dim=64):
        super().__init__()
        self.semantic = EventSemanticEmbedding(description_ids, word_vocab_size, embedding_dim)
        self.gru = nn.GRU(embedding_dim, hidden_dim, batch_first=True)
        self.attention = TemporalAttention(hidden_dim)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2), nn.GELU(),
            nn.Dropout(0.15), nn.Linear(hidden_dim // 2, num_classes),
        )

    def forward(self, event_ids):
        valid = event_ids.ne(0)
        hidden, _ = self.gru(self.semantic(event_ids))
        pooled, weights = self.attention(hidden, valid)
        return self.classifier(pooled), weights

class LogRobustBiLSTMAttention(nn.Module):
    """LogRobust-style semantic Bi-LSTM with attention over both directions."""
    def __init__(self, description_ids, word_vocab_size, num_classes=2,
                 embedding_dim=48, hidden_dim=64):
        super().__init__()
        self.semantic = EventSemanticEmbedding(description_ids, word_vocab_size, embedding_dim)
        self.bilstm = nn.LSTM(
            embedding_dim, hidden_dim, batch_first=True, bidirectional=True,
        )
        self.attention = TemporalAttention(hidden_dim * 2)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim * 2, hidden_dim), nn.GELU(),
            nn.Dropout(0.2), nn.Linear(hidden_dim, num_classes),
        )

    def forward(self, event_ids):
        valid = event_ids.ne(0)
        lengths = valid.sum(dim=1).clamp_min(1).to(device="cpu")
        embedded = self.semantic(event_ids)
        packed = pack_padded_sequence(
            embedded, lengths, batch_first=True, enforce_sorted=False
        )
        packed_hidden, _ = self.bilstm(packed)
        hidden, _ = pad_packed_sequence(
            packed_hidden, batch_first=True, total_length=event_ids.size(1)
        )
        pooled, weights = self.attention(hidden, valid)
        return self.classifier(pooled), weights

class CNNSequenceClassifier(nn.Module):
    """Multi-kernel 1-D CNN over event embeddings (local transition patterns)."""
    def __init__(self, vocab_size, num_classes=2, embedding_dim=48,
                 channels=48, kernels=(2, 3, 5), dropout=0.2):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        self.kernels = tuple(kernels)
        self.convolutions = nn.ModuleList([
            nn.Conv1d(embedding_dim, channels, kernel_size=k, padding=k // 2)
            for k in self.kernels
        ])
        self.classifier = nn.Sequential(
            nn.Linear(channels * len(self.kernels), channels * 2),
            nn.GELU(), nn.Dropout(dropout), nn.Linear(channels * 2, num_classes),
        )

    def forward(self, event_ids):
        valid = event_ids.ne(0)
        embedded = self.embedding(event_ids).transpose(1, 2)
        pooled = []
        for conv in self.convolutions:
            feature = F.gelu(conv(embedded))
            if feature.size(-1) > valid.size(1):
                feature = feature[:, :, :valid.size(1)]
            feature = feature.masked_fill(~valid.unsqueeze(1), -1.0e9)
            pooled.append(feature.max(dim=-1).values)
        return self.classifier(torch.cat(pooled, dim=-1))
