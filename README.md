# Who can fix inherited risk?

A small demo: for vulnerable dependencies, is a fixed version listed in OSV?

## Run (Windows PowerShell)
```
pip install -r requirements.txt
python sbom.py
python collect.py
python analyze.py
```

## Results
| Project | Deps | Unknown score | Vulnerable | All fixes listed | Some without fix |
|---|---|---|---|---|---|
| flask | 100 | 23 | 10 | 10 | 0 |
| axios | 216 | 45 | 2 | 2 | 0 |
| gin | 36 | 10 | 2 | 2 | 0 |

## What surprised me
All 14 vulnerable dependencies across the three projects had fixes listed in OSV (`some_without_fix` was 0 for every project), while roughly 21%–28% of dependencies had no OpenSSF Scorecard score (`unknown_score`).

## Limitations
- Only 3 projects, so no general conclusions.
- SBOMs may include dev and test dependencies.
- A listed fix does not mean the upgrade is easy or compatible.

## Next steps
GUAC, the projects' own Scorecard scores, shared weak packages.
