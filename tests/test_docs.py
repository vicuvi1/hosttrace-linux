"""The documentation shows real output: every console block is run again and compared.

    python3 tests/test_docs.py --write     put the current output into the pages
"""
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGES = ["README.md", "docs/EXAMPLES.md"]
BLOCK = re.compile(r"```console\n\$ ((?:.*\\\n)*.*)\n((?:.*\n)*?)```")


def run(cmd: str) -> str:
    env = dict(os.environ, COLUMNS="92")
    return subprocess.run(["bash", "-c", cmd], cwd=ROOT, env=env, capture_output=True, text=True).stdout


class Documentation(unittest.TestCase):
    maxDiff = None

    def test_console_blocks_print_what_they_show(self):
        for page in PAGES:
            blocks = BLOCK.findall((ROOT / page).read_text())
            self.assertTrue(blocks, page)
            for cmd, shown in blocks:
                with self.subTest(page=page, cmd=cmd):
                    self.assertEqual(run(cmd), shown, "run: python3 tests/test_docs.py --write")

    def test_links_and_pictures_exist(self):
        for page in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md"), *(ROOT / "reports").glob("*/*.md")]:
            text = re.sub(r"^```.*?^```", "", page.read_text(), flags=re.M | re.S)
            targets = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|srcset|href)="([^"]+)"', text)
            for t in targets:
                path, _, anchor = t.partition("#")
                if "://" in t:
                    continue
                target = (page.parent / path).resolve() if path else page
                with self.subTest(page=page.name, link=t):
                    self.assertTrue(target.exists())
                    if anchor and target.suffix == ".md":
                        heads = [re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in re.findall(r"^#+ (.*)$", target.read_text(), re.M)]
                        self.assertIn(anchor, heads)

    def test_results_table_matches_the_stored_evidence(self):
        subprocess.run([sys.executable, ROOT / "lab/evaluate.py", "--out", ROOT / "evidence"], check=True, stdout=subprocess.DEVNULL)
        page = (ROOT / "docs/RESULTS.md").read_text()
        results = {x["scenario"]: x for x in json.loads((ROOT / "evidence/results.json").read_text())}
        held, clean = results.pop("05-held-back"), results.pop("06-clean-unseen")
        self.assertIn(f"stolen key: {held['found']} of {held['expected']} found", page)
        self.assertIn(f"correctly called compromised, with {held['alerts']} alerts", page)
        self.assertIn(f"never seen: {clean['alerts']} false alerts", page)
        rows = [r for r in page.splitlines() if re.search(r"\| (container|virtual machine) \|", r)]
        want = sorted((x["alerts"], f"{x['found']} of {x['expected']}" if x["expected"] else "none expected") for x in results.values())
        got = sorted((int(c[4].strip(" *")), c[3].strip(" *")) for c in (r.split("|") for r in rows))
        self.assertEqual(got, want)


if __name__ == "__main__":
    if "--write" in sys.argv:
        for page in PAGES:
            p = ROOT / page
            p.write_text(BLOCK.sub(lambda m: f"```console\n$ {m[1]}\n{run(m[1])}```", p.read_text()))
    else:
        unittest.main()
