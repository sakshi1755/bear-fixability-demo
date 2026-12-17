import glob, json, os, requests
from urllib.parse import quote
from packageurl import PackageURL

ECO = {"pypi": "PyPI", "npm": "npm", "golang": "Go"}

def get(url):
    r = requests.get(url, timeout=30)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()

def has_fix(vuln, name):
    norm = lambda s: s.lower().replace("_", "-")
    return any("fixed" in event
               for a in vuln.get("affected", [])
               if norm(a.get("package", {}).get("name", "")) == norm(name)
               for rg in a.get("ranges", []) if rg["type"] != "GIT"
               for event in rg["events"])

def lookup(purl):
    p = PackageURL.from_string(purl)
    if p.type not in ECO or not p.version:
        return None
    name = "/".join(x for x in (p.namespace, p.name) if x)
    system = "go" if p.type == "golang" else p.type
    info = get(f"https://api.deps.dev/v3/systems/{system}/packages/"
               f"{quote(name, safe='')}/versions/{quote(p.version, safe='')}")
    repo = next((x["projectKey"]["id"] for x in (info or {}).get("relatedProjects", [])
                 if x["relationType"] == "SOURCE_REPO"), None)
    card = get(f"https://api.securityscorecards.dev/projects/{repo}") if repo else None
    version = p.version.removeprefix("v") if p.type == "golang" else p.version
    r = requests.post("https://api.osv.dev/v1/query", timeout=30, json={
        "package": {"name": name, "ecosystem": ECO[p.type]}, "version": version})
    r.raise_for_status()
    vulns = [v for v in r.json().get("vulns", []) if not v.get("withdrawn")]
    return {"purl": purl, "repo": repo,
            "score": card["score"] if card else None,
            "vulns": [{"id": v["id"], "fix": has_fix(v, name)} for v in vulns]}

if __name__ == "__main__":
    out = {}
    for path in glob.glob("data/*.cdx.json"):
        with open(path, encoding="utf-8") as f:
            comps = json.load(f).get("components", [])
        purls = sorted({c["purl"] for c in comps if "purl" in c})
        project = os.path.basename(path).removesuffix(".cdx.json")
        print(project, len(purls), "components, please wait...")
        out[project] = [row for row in map(lookup, purls) if row]
    with open("data/results.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
