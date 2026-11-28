---
description: SecureCode Guardian - check IDE extensions before or after installing them
---
# Extension check

1. Extension not installed yet (publisher.name or marketplace link): `python .securecode/scg.py extensions --check <publisher.name>`
   (add `--editor antigravity`, `--editor windsurf` or `--editor cursor` to use the Open VSX listing). Nothing is installed.
2. A .vsix file: `python .securecode/scg.py extensions --vsix <file>`.
3. Otherwise, installed extensions: `python .securecode/scg.py extensions`. Ask the user once before adding `--online`.
4. Read only the console output. Report High and Medium items first with red flags and advice in plain words.
   Permissions are hints from the extension's code, not proof. This check never blocks a commit.
