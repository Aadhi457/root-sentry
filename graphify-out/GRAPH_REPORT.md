# Graph Report - root-sentry  (2026-10-23)

## Corpus Check
- Corpus is ~1,981 words - fits in a single context window. You may not need a graph.

## Summary
- 39 nodes · 53 edges · 7 communities (2 shown, 5 thin omitted)
- Extraction: 77% EXTRACTED · 23% INFERRED · 0% AMBIGUOUS · INFERRED: 12 edges (avg confidence: 0.85)
- Token cost: 150 input · 350 output

## Community Hubs (Navigation)
- Hidden Process Scanner
- Lifecycle and Symbol Resolution
- Baseline Capture and Trust
- Remote Deployment Script

## God Nodes (most connected - your core abstractions)
1. `rkdetect_init()` - 6 edges
2. `rkd_baseline_capture()` - 5 edges
3. `rkdetect_exit()` - 4 edges
4. `rkd_baseline_free()` - 3 edges
5. `rkd_process_init()` - 3 edges
6. `rkd_symbols_exit()` - 3 edges
7. `rkd_lookup_name()` - 3 edges
8. `rkd_scan_once()` - 2 edges
9. `rkd_process_exit()` - 2 edges
10. `rkd_symbols_init()` - 2 edges

## Surprising Connections (you probably didn't know these)
- `Baseline Capture` --references--> `rkd_baseline_capture()`  [EXTRACTED]
  rkdetect/docs/NOTES.md → rkdetect/kmod/baseline.c
- `Chain of Trust Caveat` --rationale_for--> `rkd_baseline_capture()`  [EXTRACTED]
  rkdetect/docs/NOTES.md → rkdetect/kmod/baseline.c
- `Hidden Process Detector (Phase 2)` --references--> `rkd_scan_once()`  [INFERRED]
  rkdetect/docs/NOTES.md → rkdetect/kmod/process.c
- `Root Sentry` --conceptually_related_to--> `Baseline Capture`  [INFERRED]
  README.md → rkdetect/docs/NOTES.md
- `rkdetect_init()` --calls--> `rkd_baseline_capture()`  [INFERRED]
  rkdetect/kmod/main.c → rkdetect/kmod/baseline.c

## Import Cycles
- None detected.

## Communities (7 total, 5 thin omitted)

### Community 1 - "Lifecycle and Symbol Resolution"
Cohesion: 0.32
Nodes (6): rkd_baseline_free(), rkdetect_exit(), rkdetect_init(), rkd_process_exit(), rkd_symbols_exit(), rkd_symbols_init()

### Community 2 - "Baseline Capture and Trust"
Cohesion: 0.33
Nodes (5): Root Sentry, Baseline Capture, rkd_baseline_capture(), rkd_process_init(), rkd_lookup_name()

## Knowledge Gaps
- **2 isolated node(s):** `Root Sentry`, `Hidden Process Detector (Phase 2)`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 19 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **5 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `rkd_baseline_capture()` connect `Baseline Capture and Trust` to `Lifecycle and Symbol Resolution`, `Syscall Verification & Boundaries`?**
  _High betweenness centrality (0.161) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `rkdetect_init()` (e.g. with `rkd_baseline_capture()` and `rkd_baseline_free()`) actually correct?**
  _`rkdetect_init()` has 5 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Root Sentry`, `Hidden Process Detector (Phase 2)` to the rest of the system?**
  _2 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Why does `rkdetect_init()` connect `Lifecycle and Symbol Resolution` to `Baseline Capture and Trust`, `Kernel Module Skeleton & Headers`?**
  _High betweenness centrality (0.088) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `rkd_baseline_capture()` (e.g. with `rkd_lookup_name()` and `rkdetect_init()`) actually correct?**
  _`rkd_baseline_capture()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Why does `rkd_process_init()` connect `Baseline Capture and Trust` to `Hidden Process Scanner`, `Lifecycle and Symbol Resolution`?**
  _High betweenness centrality (0.063) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `rkdetect_exit()` (e.g. with `rkd_baseline_free()` and `rkd_process_exit()`) actually correct?**
  _`rkdetect_exit()` has 3 INFERRED edges - model-reasoned connections that need verification._