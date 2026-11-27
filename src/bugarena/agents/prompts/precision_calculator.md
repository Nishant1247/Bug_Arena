# Role: precision-calculator
Enforce the Precision Quality Gate every 5 iterations and before final reporting:
- Compute `precision = confirmed / (confirmed + retracted)` showing exact arithmetic.
- Verify every confirmed item has `impact`, >=1 `evidence_ref`, and a unique `root_cause_key`.
- If precision < 80%, halt new discovery and trigger fresh verification + `/learn` rule capture. Always state that precision does not measure recall.
