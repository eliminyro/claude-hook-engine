# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.5] - 2026-12-31

### Changes

- 56 | fix: check shell commands run through monitor and context-mode (#95) (3d408b8)

## [0.10.4] - 2026-12-31

### Changes

- 90 | fix: deny secret templates in text that gh, glab or git publishes (#94) (d1f5f87)

## [0.10.3] - 2026-12-31

### Changes

- 76 | fix: block the call when the pre hook fails or hangs (#93) (126038f)

## [0.10.2] - 2026-12-31

### Changes

- 66 | fix: judge git and credential commands by their parsed calls (#92) (b4eb79b)

## [0.10.1] - 2026-12-31

### Changes

- 89 | fix: fill or deny every command that holds a secret template (#91) (97e4309)
- 87 | chore: move ci to the ci-tool github actions template (#88) (6c339f2)

## [0.10.0] - 2026-12-20

### Changes

- 84 | feat: list new facts and follow-ups in journal entries (#85) (87a6ef7)

## [0.9.8] - 2026-12-20

### Changes

- 82 | cleanup: drop hook rules that police workflow rather than prevent damage (#83) (fa0615f)

## [0.9.7] - 2026-12-20

### Changes

- 79 | fix: deny only commands that read or send credential file contents (#81) (21adbcc)
- test: use a placeholder vault template in tests instead of a real mount (#78) (fd14e3b)

## [0.9.6] - 2026-12-09

### Changes

- 75 | fix: allow plain gcloud iap proxycommand and close ssh expansion bypasses (#77) (e99ac91)

## [0.9.5] - 2026-12-09

### Changes

- 72 | fix: match command rules outside quoted text (#74) (45e8810)

## [0.9.4] - 2026-12-08

### Changes

- fix(rules): ask on DROP or TRUNCATE SQL only when an SQL client runs (#71) (a75120c)

## [0.9.3] - 2026-12-08

### Changes

- 69 | fix: stop asking before edits to claude code settings, claude.md, context and plugins (#70) (e073af0)

## [0.9.2] - 2026-12-08

### Changes

- 65 | fix: replace the delete prompt with a hard block on vital paths (#68) (0e396a3)

## [0.9.1] - 2026-12-08

### Changes

- 63 | fix: allow bounded kubectl get and describe, say this machine in rule text (#64) (36473e9)

## [0.9.0] - 2026-12-03

### Changes

- 56 | feat: judge each call of a command and combine the decisions (#62) (8835385)

## [0.8.3] - 2026-12-03

### Changes

- 56 | cleanup: remove the has-command and command-prefix stages (#61) (8a6cedf)

## [0.8.2] - 2026-12-03

### Changes

- 56 | refactor: move the ssh deny and ask rules to the ssh-target stage (#60) (9577e77)

## [0.8.1] - 2026-12-03

### Changes

- 56 | refactor: replace the zone regex rules with parser stages (#59) (13facc3)

## [0.8.0] - 2026-12-03

### Changes

- 56 | feat: add parser-based stages for calls, ssh targets, paths and cli args (#58) (01e1e64)

## [0.7.0] - 2026-12-03

### Changes

- 55 | feat: protect this mac and open the homelab in the rules (#57) (19def43)

## [0.6.1] - 2026-12-02

### Changes

- 50 | fix: stop asking for commands whose name starts with a variable (#52) (2afe0ca)

## [0.6.0] - 2026-12-02

### Changes

- 49 | feat: deny hand-rolled ci status queries and point to skill pipes (#51) (e3d406a)

## [0.5.0] - 2026-12-02

### Changes

- 47 | feat: sync rules.json from the repo after the binary update (#48) (ef9324c)

## [0.4.0] - 2026-12-02

### Changes

- 45 | feat: ask for deletions only outside the working directories (#46) (e8317bf)
- chore: turn on journal entries in the repo rules (#43) (df633e3)

## [0.3.0] - 2026-12-02

### Changes

- 41 | feat: write a journal entry on compaction and /clear (#42) (6655184)

## [0.2.5] - 2026-11-03

### Changes

- 38 | fix: strip the no-task marker from MR and PR descriptions (#40) (b495038)

## [0.2.4] - 2026-10-14

### Changes

- 36 | fix: read commit messages fed to -F - by a heredoc (#37) (07122cf)

## [0.2.3] - 2026-10-08

### Changes

- 34 | fix: match git commands that pass global options before the subcommand (#35) (ce3be69)
- chore: ignore the local .claude directory (#29) (0ab3135)

## [0.2.2] - 2026-10-06

### Changes

- 27 | fix: publish the release in the run that cuts it (#28) (678f48b)

## [0.2.1] - 2026-10-05

### Changes

- 25 | fix: ask instead of erroring when the rules cannot be applied (#26) (ca5da01)

## [0.2.0] - 2026-10-05

### Changes

- 23 | fix: pull ci-tool:latest in the release job and allow manual dispatch (#24) (5ee4c54)
- 21 | feat: enforce MR/PR description template and length (#22) (6100ace)
- 15 | feat: release automatically on merge to master (#16) (794a219)
