# Notaire security: guide for agents

This repository holds the protection of the repository as code, the security checks and their documents. [`MODULE.md`](MODULE.md) says what others may rely on and what this one reads from outside. The product and its full rules are in [notaire](https://github.com/matiaspakua/notaire/blob/main/AGENTS.md).

## Where things are

- `rulesets/`: the desired protection of `main`
- `policy/`, `semgrep/`, `cases/`: what the checks look for
- `tools/`, `run_gates.py`: how they run
- `docs/`: the security program
- `tests/`: the guards; a new one is also named in `verify.sh`

## How to work

1. Start from an issue, on a branch from an updated `main`.
2. Write the test that fails first, then the change.
3. Run `bash verify.sh`. A change is ready when it passes.
4. Update `MODULE.md` when what others rely on changes.
5. Use Conventional Commits. The product pins this repository by commit, so say in the pull request what it must update.

## Rules

- Do not run `apply-protect-main-ruleset.sh` or `enable-gh-secure.sh --apply`: they change GitHub and need the owner.
- Never publish a finding or a secret in an issue, a pull request or a log.
- Put no application code here, and no copy of a control that lives in the product.
