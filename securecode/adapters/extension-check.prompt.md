---
mode: agent
description: SecureCode Guardian - check IDE extensions before or after installing them
tools: ['runCommands']
---
Check IDE extensions with SecureCode Guardian. Follow the "IDE extensions" section of `.securecode/skill/SKILL.md`.

- If I named an extension I have not installed yet (publisher.name or a marketplace link), run
  `python .securecode/scg.py extensions --check <publisher.name>`. It downloads and analyses the package without installing it.
- If I named a .vsix file, run `python .securecode/scg.py extensions --vsix <file>`.
- Otherwise run `python .securecode/scg.py extensions` and ask me once whether to add `--online`
  (it sends only extension and publisher IDs to the marketplaces).

Read only the console output. Tell me High and Medium items first, their red flags and the advice in plain words.
Say that permissions are hints from the extension's code, not proof.
