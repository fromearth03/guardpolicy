"""CPU inference with the released LineVul classifier and CodeBERT tokenizer."""
from bisect import bisect_left
from collections import defaultdict
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re

from .source import mask_noncode


HERE = Path(__file__).resolve().parent
BLOCK_SIZE = 512
THRESHOLD = 0.5
PUNCTUATION = str.maketrans('', '', '!#$%&()*+,-./:;<=>?@[\\]^`{|}~')


def rank_lines(code, start, offsets, special_tokens, attention, top_k):
    """Sum incoming token attention by physical line and rank lines containing code."""
    newlines = [match.start() for match in re.finditer('\n', code)]
    eligible = [bool(line.translate(PUNCTUATION).strip()) for line in mask_noncode(code).split('\n')]
    scores = defaultdict(float)
    for (left, right), special, score in zip(offsets, special_tokens, attention, strict=True):
        if special or left == right:
            continue
        token = code[left:right]
        if token.strip():
            left += len(token) - len(token.lstrip())
        line = bisect_left(newlines, left)
        if eligible[line]:
            scores[start + line] += score
    ranked = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    return [{'line': line, 'score': score} for line, score in ranked[:top_k]]


class LineVul:
    def __init__(self, *, explain=False):
        from importlib.metadata import version

        models = HERE / 'models'
        checkpoint = json.loads((HERE / 'provenance.json').read_text())['checkpoint']
        path = models / checkpoint['filename']
        if not path.is_file():
            raise ValueError('LineVul checkpoint is missing. See docs/linevul.md for setup.')
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if path.stat().st_size != checkpoint['size_bytes'] or digest != checkpoint['sha256']:
            raise ValueError('LineVul checkpoint does not match its recorded provenance')

        import torch
        from transformers import RobertaConfig, RobertaForSequenceClassification, RobertaTokenizerFast

        torch.set_num_threads(2)
        os.environ.setdefault('TOKENIZERS_PARALLELISM', 'false')
        tokenizer_path = models / 'codebert-base'
        self.tokenizer = RobertaTokenizerFast.from_pretrained(
            tokenizer_path, local_files_only=True, trim_offsets=False,
        )
        config = RobertaConfig.from_pretrained(
            tokenizer_path, local_files_only=True, num_labels=2,
            attn_implementation='eager' if explain else 'sdpa',
        )
        # The original wrapper uses encoder.roberta and its own two-class head.
        # Its inherited roberta and encoder.classifier parameters are unused.
        saved = torch.load(path, map_location='cpu', weights_only=True, mmap=True)
        weights = {key.removeprefix('encoder.'): value for key, value in saved.items()
                   if key.startswith(('encoder.roberta.', 'classifier.'))}
        weights.pop('roberta.embeddings.position_ids', None)
        with torch.device('meta'):
            self.model = RobertaForSequenceClassification(config)
        self.model.load_state_dict(weights, strict=True, assign=True)
        # Rebuild the non-persistent buffers created on the meta device.
        embeddings = self.model.roberta.embeddings
        positions = torch.arange(config.max_position_embeddings, device='cpu').unsqueeze(0)
        embeddings.position_ids = positions
        embeddings.token_type_ids = torch.zeros_like(positions)
        self.model.eval()
        self.torch = torch
        self.versions = {'torch': torch.__version__, 'transformers': version('transformers'),
                         'tokenizers': version('tokenizers')}

    def _encode(self, functions, **options):
        tokens = self.tokenizer(
            functions, truncation=True, max_length=BLOCK_SIZE, return_tensors='pt', **options,
        )
        tokens['attention_mask'] = tokens['input_ids'].ne(self.tokenizer.pad_token_id)
        return tokens

    def probabilities(self, functions, batch_size=4):
        """Run function-level classification in small dynamically padded batches."""
        functions = iter(functions)
        while batch := list(islice(functions, batch_size)):
            tokens = self._encode(batch, padding=True)
            with self.torch.inference_mode():
                result = self.model(**tokens)
                probabilities = result.logits.softmax(dim=-1)[:, 1].tolist()
            yield from probabilities

    def explain(self, function, top_k):
        tokens = self._encode(function.code, return_offsets_mapping=True, return_special_tokens_mask=True)
        offsets = tokens.pop('offset_mapping')[0].tolist()
        special = tokens.pop('special_tokens_mask')[0].tolist()
        with self.torch.inference_mode():
            result = self.model(**tokens, output_attentions=True)
            probability = result.logits.softmax(dim=-1)[0, 1].item()
            # The paper sums self-attention across all 12 encoder blocks.
            # Each term sums all heads and queries into incoming attention per key.
            attention = sum(layer[0].sum(dim=(0, 1)) for layer in result.attentions).tolist()
        top_lines = rank_lines(function.code, function.start, offsets, special, attention, top_k)
        truncated = max(right for _, right in offsets) < len(function.code)
        return probability, top_lines, truncated
