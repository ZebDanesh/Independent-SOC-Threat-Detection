# Validation and limitations

## Reproduce the independent demonstration

Prerequisite: Python 3.9+ on a local computer. No pip packages or cloud resources are required. Run from the repository root:

```bash
python3 src/analyze.py
python3 -m unittest discover -s tests -v
```

On Windows, replace python3 with py or python if needed.

The analyzer reads 33 fictional JSONL events and writes the two output reports. It emits 5 candidate alerts: 2 high-priority and 3 medium-priority. The data is intentionally small and deterministic. The 18 tests verify boundary conditions, grouping, priority logic, negative examples, invalid/duplicate record handling and report reproducibility.

## Expected results

| Rule | Candidates | Priority |
|---|---:|---|
| SOC-01 | 1 | High |
| SOC-02 | 1 | High |
| SOC-03 | 1 | Medium |
| SOC-04 | 1 | Medium |
| SOC-05 | 1 | Medium |
| Total | 5 | 2 high / 3 medium |

The supplied test suite was executed during portfolio preparation; all 18 test methods passed. Successful tests establish only that the Python functions behaved as expected for this fixture. No live SOC or Splunk integration is tested; no production accuracy, recall, precision or coverage claim can be inferred.

## Proposed next independent lab iteration

- Set up a personal SIEM environment with approved data and verify timestamp parsing and field normalization.
- Import this repository's synthetic dataset; compare event counts and query candidates, documenting fixed-bin vs. rolling-window differences.
- Create a review dashboard and a case-triage workflow using only synthetic inputs.
- Collect independently generated, permission-cleared evidence; redact irreversibly and verify image metadata.
- Tune thresholds with additional benign datasets and document coverage gaps.

These are proposed extensions, not completed tasks.
