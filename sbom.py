import os, subprocess

def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

os.makedirs("repos", exist_ok=True)
os.makedirs("data", exist_ok=True)
commits = []
for repo in ["pallets/flask", "axios/axios", "gin-gonic/gin"]:
    name = repo.split("/")[1]
    path = f"repos/{name}"
    if not os.path.isdir(path):
        run("git", "clone", "--depth", "1", "-c", "core.longpaths=true",
            f"https://github.com/{repo}", path)
    commits.append(f"{repo} {run('git', '-C', path, 'rev-parse', 'HEAD')}")
    run("syft", f"dir:{path}", "-o", f"cyclonedx-json=data/{name}.cdx.json")
    print("done", name)

with open("data/commits.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(commits) + "\n")
