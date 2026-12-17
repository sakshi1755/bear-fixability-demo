import json

def summarize(rows, low=5.0):
    vul = [r for r in rows if r["vulns"]]
    fixable = [r for r in vul if all(v["fix"] for v in r["vulns"])]
    return {"deps": len(rows),
            "unknown_score": sum(r["score"] is None for r in rows),
            "low_score": sum(r["score"] is not None and r["score"] < low for r in rows),
            "vulnerable": len(vul),
            "all_fixes_listed": len(fixable),
            "some_without_fix": len(vul) - len(fixable)}

if __name__ == "__main__":
    with open("data/results.json", encoding="utf-8") as f:
        results = json.load(f)
    lines = [f"{project}: {summarize(rows)}" for project, rows in results.items()]
    print("\n".join(lines))
    with open("data/summary.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
