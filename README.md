# devmemory

A small Claude Code skill that gives each project a memory (`.devmemory/`): a code map, a
`file:line` symbol index, progress notes, learnings and decisions. The AI looks code up instead of
re-reading whole files, and a fresh chat picks up where the last one stopped.

Inspired by [arifbiswas/code-assist](https://github.com/arifbiswas/code-assist) (MIT), re-implemented
smaller: no hooks, no background updates, Python standard library only, no network.

## Install
```bash
git clone git@github.com:dev-ziaulhoque/devmemory-skill.git ~/devmemory-skill
bash ~/devmemory-skill/install.sh
```
## Use (inside a project, in Claude Code)
`/devmemory init` · `/devmemory sync` · `/devmemory find <name>` · `/devmemory learn "<rule>"` ·
`/devmemory decide "<what>" "<why>"` · `/devmemory progress "<text>"` · `/devmemory status`

## Security
Offline, stdlib-only, never executes project code. `scripts/scan.py scan <project>` is a read-only
malware-pattern scan and `scripts/scan.py verify` checks the skill itself for tampering.
See [SECURITY.md](SECURITY.md).

Requires Python 3.8+. License: MIT.
