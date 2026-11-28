"""Build the VS Code extension (VSIX) with the kit bundled. Needs only Python (no Node or vsce).

Run: python extension/build_vsix.py [--out DIR]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

EXT = Path(__file__).resolve().parent
ROOT = EXT.parent
KIT = ROOT / "securecode"
SOURCES = ["extension.js", "lib.js", "README.md"]
CONTENT_TYPES = {".json": "application/json", ".js": "application/javascript", ".md": "text/markdown",
                 ".py": "text/plain", ".txt": "text/plain", ".yml": "text/yaml", ".vsixmanifest": "text/xml",
                 ".template": "text/plain"}
SKIP = re.compile(r"(^|/)(__pycache__|out|local|backup)(/|$)|\.pyc$")


def version() -> str:
    return re.search(r'VERSION = "([^"]+)"', (KIT / "engine" / "__init__.py").read_text(encoding="utf-8")).group(1)


def manifest(pkg: dict) -> str:
    props = {
        "Microsoft.VisualStudio.Code.Engine": pkg["engines"]["vscode"],
        "Microsoft.VisualStudio.Code.ExtensionDependencies": "",
        "Microsoft.VisualStudio.Code.ExtensionPack": "",
        "Microsoft.VisualStudio.Code.ExtensionKind": ",".join(pkg.get("extensionKind", ["workspace"])),
        "Microsoft.VisualStudio.Code.LocalizedLanguages": "",
        "Microsoft.VisualStudio.Services.GitHubFlavoredMarkdown": "true",
    }
    prop_xml = "\n".join(f"      <Property Id={quoteattr(k)} Value={quoteattr(v)} />" for k, v in props.items())
    return f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id={quoteattr(pkg["name"])} Version={quoteattr(pkg["version"])} Publisher={quoteattr(pkg["publisher"])} />
    <DisplayName>{escape(pkg["displayName"])}</DisplayName>
    <Description xml:space="preserve">{escape(pkg["description"])}</Description>
    <Tags>{escape(",".join(pkg.get("keywords", [])))}</Tags>
    <Categories>{escape(",".join(pkg.get("categories", [])))}</Categories>
    <GalleryFlags>Public</GalleryFlags>
    <Properties>
{prop_xml}
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code" />
  </Installation>
  <Dependencies />
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />
    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />
  </Assets>
</PackageManifest>
"""


def build(out_dir: Path) -> Path:
    pkg = json.loads((EXT / "package.json").read_text(encoding="utf-8"))
    pkg["version"] = version()
    files = {"extension/package.json": (json.dumps(pkg, indent=2) + "\n").encode("utf-8")}
    for name in SOURCES:
        files[f"extension/{name}"] = (EXT / name).read_bytes()
    for p in sorted(KIT.rglob("*")):
        rel = p.relative_to(KIT).as_posix()
        if p.is_file() and not SKIP.search(rel):
            files[f"extension/kit/securecode/{rel}"] = p.read_bytes()
    files["extension.vsixmanifest"] = manifest(pkg).encode("utf-8")
    exts = sorted({Path(n).suffix.lower() for n in files if Path(n).suffix})
    types = "".join(f'<Default Extension="{e}" ContentType="{CONTENT_TYPES.get(e, "application/octet-stream")}"/>' for e in exts)
    files["[Content_Types].xml"] = (f'<?xml version="1.0" encoding="utf-8"?>\n<Types xmlns="http://schemas.openxmlformats.org/'
                                    f'package/2006/content-types">{types}</Types>\n').encode("utf-8")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"securecode-guardian-v{pkg['version']}.vsix"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in ["[Content_Types].xml", "extension.vsixmanifest"] + sorted(n for n in files if n.startswith("extension/")):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, files[name])
    return path


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "dist"), help="Output folder (default: dist/)")
    out = build(Path(ap.parse_args().out))
    print(f"built {out} ({out.stat().st_size // 1024} KB)")
    sys.exit(0)
