# Multi-Tenant Engineering Docs Copilot — RAG Evaluation Report

- Generated: `2026-12-19T06:17:04.800496+00:00`
- Dataset: `golden_eval.json` (14 cases, top_k=5)
- Providers: embedding=`local`, llm=`extractive`

| Configuration | Hit Rate@5 | Recall@5 | MRR | nDCG@5 | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 1.000 | 0.000 | 7.25 |
| `vector` | 1.000 | 1.000 | 1.000 | 1.000 | 0.783 | 0.900 | 0.929 | 0.000 | 6.11 |
| `lexical` | 1.000 | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 1.000 | 0.000 | 5.73 |
| `baseline_hybrid_naive_gate` | 1.000 | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 0.929 | 0.000 | 3.40 |
| `baseline_lexical_strict_and` | 0.700 | 0.700 | 0.700 | 0.700 | 0.483 | 0.700 | 0.786 | 0.000 | 3.41 |
