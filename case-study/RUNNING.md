# Running The Crescent Harbor Direct Filer

## Prerequisites

- Python 3.10+
- Docker (recommended for running the mock customs service)

## 1. Start the mock Authority endpoint

From the repository root:

```bash
cd case-study/mock-customs
docker compose up --build
```

The service listens on `http://localhost:8080`.

## 2. Install filer dependencies

In a separate terminal:

```bash
cd case-study
python -m pip install -r requirements.txt
```

## 3. Run a single scenario (debug)

```bash
cd case-study
python run_single_scenario.py scenarios/01-aurora-borealis.json
```

Optional flags:

- `--base-url http://localhost:8080`
- `--schema-path schema/manifest.schema.json`
- `--rules-path rules/rules.json`
- `--secrets-path mock-customs/secrets.json`

## 4. Run all 8 scenarios and generate report

```bash
cd case-study
python run_scenarios.py
```

This writes `case-study/results.json` using the grader-compatible `{"results": [...]}` format.

## Notes

- The filer computes `arrival.eta` as `now() + _etaOffsetHours` at runtime.
- Business rules are enforced before transmission; schema or rules failures are not sent to the Authority.
- HMAC request signing follows Section 10.3 of the spec for both submission and ack polling calls.
