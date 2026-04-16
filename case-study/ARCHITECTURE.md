# ARCHITECTURE

## What I built

I implemented a Python-based direct filer with two CLI entrypoints:

- `run_single_scenario.py` to debug one input fixture
- `run_scenarios.py` to process all scenarios and write `results.json`

Pipeline stages (in order):

1. Build manifest from scenario input, adding missing required fields (`manifestId`, `filer`, `filerSignature`, computed `arrival.eta`)
2. Validate against `schema/manifest.schema.json` (Draft 2020-12)
3. Evaluate all 25 business rules from `rules/rules.json`
4. Sign and transmit with HMAC-SHA256 to `POST /v3/manifests`
5. Poll `GET /v3/acks/{receiptId}` until terminal status and record outcome

Core modules:

- `filer/manifest_builder.py`
- `filer/schema_validation.py`
- `filer/rules_engine.py`
- `filer/customs_client.py`
- `filer/pipeline.py`

## Design decisions

- Schema-first, then rules: keeps failure categories clean (`rejected_by_schema` vs `rejected_by_rules`) and avoids running cross-field logic on structurally invalid payloads.
- Data-driven rules: rule metadata is read from `rules/rules.json`; the engine dispatches by check type (`regex`, `minValue`, `custom`, etc.), avoiding a single monolithic conditional block.
- Monetary accuracy: valuation rules use `Decimal` with half-away-from-zero behavior via `ROUND_HALF_UP`.
- Protocol correctness: signature canonicalization exactly follows Section 10.3 for both POST and GET ack polling.
- Amendment readiness: in-memory manifest history supports R-024/R-025 invariants and monotonic sequencing.

## Ambiguity resolutions

- R-005 vessel name normalization: reject lowercase input instead of silently mutating it, to preserve audit clarity and upstream data quality accountability.
- R-014 hazmat weight availability: enforce strictly; if a HAZ container lacks `grossWeightKg`, reject because the 25% check cannot be computed responsibly.
- R-023 filing clock semantics: treat client transmission time as authoritative for pre-send filing-window checks.

## What I cut (and why)

- Persistent data store (history/audit remains in-memory for this exercise)
- Retry/backoff queueing for transient transport failures
- Formal automated test suite (validated with full scenario runs against the mock)

These were deferred to keep scope aligned with the assignment time budget.

## Scale-up plan (5 documents x 3 regulators)

1. Introduce a document-type abstraction (builder/schema/rules pack per doc type)
2. Add regulator adapters (auth, endpoint, ack semantics per regulator)
3. Add durable storage for submissions, receipts, terminal acks, and amendment lineage
4. Add versioned policy packs keyed by regulator + effective date
5. Add observability (structured logs, tracing, metrics, alerting)

## With infinite time

- Conformance harness and replay tests for every spec/rule version
- Mutation-style tests for rule robustness
- Immutable audit ledger and stronger key rotation workflows
- Operations UI for rejection triage and controlled resubmission

## Stack choice

Python was chosen for speed and clarity in a spec-heavy integration problem: strong JSON/date/decimal tooling, mature schema and HTTP libraries, and readable code for reviewer walkthroughs.
