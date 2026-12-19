# Multi-Tenant Engineering Docs Copilot — RAG Evaluation Report

- Generated: `2026-12-19T06:05:22.326474+00:00`
- Dataset: `golden_eval.json` (14 cases, top_k=5)
- Providers: embedding=`local`, llm=`extractive`

| Mode | Recall@K | MRR | nDCG@K | Keyword Hit | Citation Valid | Abstention Acc | Leakage Rate | Avg Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `hybrid` | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 1.000 | 0.000 | 7.77 |
| `vector` | 1.000 | 1.000 | 1.000 | 0.783 | 0.900 | 0.929 | 0.000 | 6.61 |
| `lexical` | 1.000 | 1.000 | 1.000 | 0.850 | 1.000 | 1.000 | 0.000 | 6.08 |
