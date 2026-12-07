# ADR-003: Classifiers — Off-the-Shelf Only (No Training)

| | |
|---|---|
| **Status** | Accepted |
| **Date** | 2026-09-30 |

## Context

The research question is about **routing architecture** (session-aware vs. stateless), not about building a better classifier. Training custom classifiers would introduce a confound: improvements in detection rate might reflect better classification rather than better routing context.

Candidate classifiers: Meta PromptGuard 2 (transformer-based injection detector), LLM Guard (rule + model ensemble), custom fine-tune.

## Decision

Use off-the-shelf classifiers only — PromptGuard 2 and LLM Guard — with no fine-tuning or re-training. Both are integrated behind a common adapter interface so they can be swapped or ablated independently.

## Consequences

- Classifier performance is fixed; any detection delta between L0/L1 and L2/L3 is attributable to routing context richness, not classifier quality.
- PromptGuard 2 requires a CPU-feasible model variant to stay within latency budget; document the chosen variant.
- Off-the-shelf classifiers may drift between versions; eval must pin classifier versions.

## Update (2026-12-04)

Still off the shelf with no training, but the backends changed. `CLASSIFIER_BACKEND` selects one of:

| Backend | Model | Where it runs |
|---|---|---|
| `local` | `protectai/deberta-v3-base-prompt-injection-v2` (DeBERTa) | Classifier sidecar (`deploy/classifier/`) |
| `promptguard` | Prompt Guard 2 (86M or 22M) | Hosted by Groq |
| `llmguard` | LLM Guard's prompt-injection scanner | In process, optional install |
| `mock`, `none` | none | Tests; `none` refuses requests that carry tool results |

`local` is the one the evaluation and the AWS deployment use (decided 2026-11-14). The classifier turned out to be an unreliable link: it misses directives in long or polite text and flags benign structured records (#99, #190; see the README's *Known limitations*). The controls added since (provenance, the destination allowlist, user-named destinations, approvals) are designed so a classifier miss alone can't exfiltrate data. A classifier we train ourselves is a possible long-term replacement, outside this evaluation.
