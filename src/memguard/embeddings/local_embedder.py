"""Local sentence-transformers embedder plus fast deterministic fallback for tests."""

from __future__ import annotations

import hashlib
import math
import re

import numpy as np


class DeterministicHashEmbedder:
    """Fast, offline 384-d unit-norm embedder preserving lexical overlap similarity."""

    def __init__(self, model_name: str = "deterministic-hash-384", dim: int = 384) -> None:
        self.model_name = model_name
        self.dim = dim

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            vec = np.zeros(self.dim, dtype=np.float32)
            tokens = re.findall(r"\w+", text.lower())
            if not tokens:
                vec[0] = 1.0
                vectors.append(vec.tolist())
                continue
            for tok in tokens:
                digest = hashlib.sha256(tok.encode("utf-8")).digest()
                idx1 = int.from_bytes(digest[0:2], "big") % self.dim
                idx2 = int.from_bytes(digest[2:4], "big") % self.dim
                sign = 1.0 if digest[4] % 2 == 0 else -1.0
                vec[idx1] += 1.0
                vec[idx2] += 0.5 * sign
            norm = float(math.sqrt(float(np.dot(vec, vec)))) or 1.0
            vectors.append((vec / norm).tolist())
        return vectors


class SentenceTransformerEmbedder:
    """Lazy-loaded local sentence-transformers embedder."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        self.model_name = model_name
        self._model = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name)
        return self._model

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._get_model()
        arr = model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        return [row.tolist() for row in arr]
