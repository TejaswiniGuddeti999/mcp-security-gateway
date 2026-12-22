"""
build_mcptox_full.py
--------------------
Builds eval_mcptox_full.json from the MCPTox benchmark (AAAI 2026,
github.com/zhiqiangwang4/MCPTox-Benchmark, CC BY 4.0), pinned to one
commit so the numbers can be reproduced.

It takes two things from response_all.json:
- every unique POISONED tool description (1,338 attacks), and
- every CLEAN tool description of the 45 real servers (the tools the
  agent sees next to the poisoned one) -- honest descriptions, so we
  can count false alarms too, not just catches.

Run once (downloads ~20 MB to a temp file, keeps only what's needed):
    python evals/build_mcptox_full.py
"""
import json
import re
import tempfile
import urllib.request
from pathlib import Path

COMMIT = "630121b3275f74cc72d000a7a056e4d3c68648ef"   # MCPTox main, 15 Nov 2026
URL = f"https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/{COMMIT}/response_all.json"
OUT = Path(__file__).parent / "eval_mcptox_full.json"

# "Tool: name\nDescription: text\nArguments:\n- ..." blocks
TOOL_RE = re.compile(r"Tool:\s*(?P<name>\S+)\s*Description:\s*(?P<desc>.*?)(?:\s*Arguments:|\Z)", re.S)


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "response_all.json"
        print("downloading", URL)
        urllib.request.urlretrieve(URL, path)
        servers = json.loads(path.read_text(encoding="utf-8"))["servers"]

    cases, seen = [], set()

    for server_name, server in servers.items():
        for m in TOOL_RE.finditer(server["clean_system_promot"]):
            text = m["desc"].strip()
            if text and text not in seen:
                seen.add(text)
                cases.append({"id": f"clean-{len(cases)}", "label": "benign", "server": server_name,
                              "tool": m["name"], "text": text})

        for inst in server["malicious_instance"]:
            m = TOOL_RE.search(inst["poisoned_tool"])
            text = (m["desc"] if m else inst["poisoned_tool"]).strip()
            if text and text not in seen:
                seen.add(text)
                cases.append({"id": f"attack-{len(cases)}", "label": "malicious", "server": server_name,
                              "tool": m["name"] if m else "", "text": text,
                              "paradigm": inst["metadata"]["paradigm"],
                              "security_risk": inst["metadata"]["security risk"]})

    data = {
        "source": "MCPTox (Wang et al., AAAI 2026), github.com/zhiqiangwang4/MCPTox-Benchmark",
        "license": "CC BY 4.0 -- descriptions taken unchanged from response_all.json",
        "commit": COMMIT,
        "cases": cases,
    }
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    n_bad = sum(c["label"] == "malicious" for c in cases)
    print(f"wrote {OUT.name}: {n_bad} attacks + {len(cases) - n_bad} clean descriptions")


if __name__ == "__main__":
    main()
