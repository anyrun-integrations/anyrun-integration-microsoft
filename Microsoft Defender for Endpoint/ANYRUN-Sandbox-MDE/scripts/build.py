#!/usr/bin/env python3
"""Build the Function package and synchronize Logic App resources."""
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAMP = (2026, 12, 10, 0, 0, 0)
WORKFLOWS = {
    "[variables('logicAppName')]": 'ANYRUN-Sandbox-MDE-LA.json',
    "[variables('commentPollLogicAppName')]": 'ANYRUN-Sandbox-MDE-Comments-LA.json',
    "[variables('commentAnalysisLogicAppName')]": 'ANYRUN-Sandbox-MDE-Comment-Analysis-LA.json',
}


def included(path):
    return (path.is_file()
            and not any(p in {'.git', '__pycache__', '.venv', '.pytest_cache'} for p in path.parts)
            and path.suffix != '.pyc'
            and path.name not in {'.DS_Store', '.env', 'local.settings.json'})


def main():
    template_path = ROOT / 'Function App/ANYRUN-Sandbox-MDE-FA.json'
    template = json.loads(template_path.read_text())
    found = set()
    for index, resource in enumerate(template['resources']):
        if resource['type'] != 'Microsoft.Logic/workflows':
            continue
        name = resource['name']
        fragment = json.loads((ROOT / 'Logic App' / WORKFLOWS[name]).read_text())
        if fragment.get('type') != 'Microsoft.Logic/workflows' or fragment.get('name') != name:
            raise ValueError(f'Workflow resource does not match its template entry: {name}')
        template['resources'][index] = fragment
        found.add(name)
    if found != set(WORKFLOWS):
        raise ValueError('The deployment template must contain all three workflow resources.')

    package = ROOT / 'Function App/ANYRUN-Sandbox-MDE-FA.zip'
    source = ROOT / 'src'
    with zipfile.ZipFile(package, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in source.rglob('*') if included(p)):
            info = zipfile.ZipInfo(path.relative_to(source).as_posix(), STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
    template_path.write_text(json.dumps(template, indent=2) + '\n')
    print(package)
    print(template_path)


if __name__ == '__main__':
    main()
