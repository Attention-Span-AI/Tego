# Tego user guide

New here? Read in this order: the [install page](https://github.com/Attention-Span-AI/Tego/blob/main/docs/INSTALL.md),
then [setup.md](setup.md). Read the other pages when you need them.

## Start here

| Page | It answers |
| ---- | ---------- |
| [setup.md](setup.md) | How do I start my agent with Tego? (`tego claude`, `tego setup`) |
| [ask-first.md](ask-first.md) | How do I let an agent do some things only after I say yes, and where do I answer? |
| [presets.md](presets.md) | Which ready-made rules can my contract start from, how do I combine and pin them, and what does each not cover? (a draft) |
| [environment.md](environment.md) | Which of my shell's variables does the agent get, and how do I pass one it needs? |
| [learn.md](learn.md) | How do I get rules from what a program did, and what do the learned rules allow? |
| [mcp-tools.md](mcp-tools.md) | How do I allow, hold for approval or deny single tools of an MCP server, and change that live? |
| [pi.md](pi.md) | How do I run Pi (the terminal agent `pi`) under rules, how is its model routed and its sign-in passed, and what was run? |
| [commands.md](commands.md) | Which command does what? Agents, sessions, approvals, presets and the dashboard, and the older commands. |
| [reason-channel.md](reason-channel.md) | Why was my agent refused, and how does the agent learn why? (a draft) |

## Where you run it

| Page | It answers |
| ---- | ---------- |
| [setup-details.md](setup-details.md) | Which step is this machine on, what do `--json` and `-v` print, and how do SSH, service accounts and WSL work? |
| [self-check.md](self-check.md) | Does Tego refuse what it should on this machine? (`tego machine test`) |
| [nixos.md](nixos.md) | How do I install Tego on NixOS and make a first run, what do I write differently there, and what is not tried? |
| [nixos-flake.md](nixos-flake.md) | How do I get Tego on NixOS as a flake, a NixOS module or a home-manager module, and what does the NixOS test check prove? |
| [nixos-details.md](nixos-details.md) | What was run on NixOS, what did each run show, and how does each NixOS difference work? |
| [container.md](container.md) | How do I run an agent under Tego in a container on a server, which tiers work there, and where do the record and its anchor live? |
| [ci-receipt.md](ci-receipt.md) | How do I run an AI agent in CI, retain a record and explicitly consent to optional signing? |
| [ci-verification.md](ci-verification.md) | How do I check exact CI bundles, identities and retained record bytes? |

## More about rules, runs and records

| Page | It answers |
| ---- | ---------- |
| [contracts.md](contracts.md) | Which contracts did Tego find, do they compile now, and where did their rules come from? |
| [built-in-refusals.md](built-in-refusals.md) | Which host, Tego and terminal surfaces does every enforcing run refuse? |
| [live-modes.md](live-modes.md) | Can I change a running agent's rules, and what does Locked promise? Adjustable is not in this edition. (a draft) |
| [model-routes.md](model-routes.md) | How do I send a running agent's model calls to another approved backend, and back, without stopping it? |
| [local-approvals.md](local-approvals.md) | How can an administrator require a separate root terminal for each approval? |
| [agents.md](agents.md) | Where does the found list come from, what do run stages mean, and how do I repair unreadable scan state? |
| [scan.md](scan.md) | What can a basic snapshot find, what stays private, and what does CI learn? |
| [baseline.md](baseline.md) | What baseline configuration is parsed today, and why does it add no enforced rule yet? |

## What the pages say about requirements

Tier cgroup, tier bpflsm and adopt need root. They, and the Adjustable mode, are not in this edition, which runs rules at tier
landlock and needs no privilege: where a page names them it describes releases up to v0.2.0-rc.7. See
[TIERS.md](../TIERS.md).

## For the people who change these pages

These pages are for the person who runs agents under Tego. They say what a command does and what it needs. The
specifications, the architecture decision records and the design notes under `docs/` are for the people who change
Tego; the guide does not repeat them.

A paragraph of these pages that names tier cgroup, tier bpflsm, adopt or the root tiers says in the same paragraph, in
words and not only in a code block, that it needs root; TestUserDocsNameRootRequirement in `tools/rulecheck` fails the
build when one does not.

A statement about something that does not exist yet carries one fixed label, written exactly as below, in the same
paragraph as the statement. The label opens the paragraph that defines it.

Not built yet. No code for the feature exists. The page says what is planned and never what works, and it
gives no command to run.

Every page in this directory is listed above with one line saying what it answers. A page that is not listed
fails TestUserDocsIndexListsEveryPage, and a link to a page that does not exist fails the repository's link
check.
