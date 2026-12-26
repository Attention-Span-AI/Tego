<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# ADR 0207: A link an agent may change does not choose what a write entry grants

Status: **accepted 2026-12-25**, built (`TestAWriteEntryIsNotLedOutByTheAgent`, `TestALinkOfTheAgentsOpensNothing`,
`TestAWriteEntrysPlaceIsNotReadTwice`, `TestALinkWhereAnotherAgentMayWrite`, `TestAProgramEntryIsNotLedToAHiddenPlace`,
`TestAHiddenPlaceNamedThroughALink`, `TestAProjectLedAwayByOtherRules`, `TestAFolderAnEarlierRunMadeALink`,
`TestAProjectInsideAnotherAgentsProject`, `TestAPersonsOwnLinkedFolder`, `TestWhatRulesGiveOutsideTheirProject`,
`TestAPersonsOwnLinkInAFolderWithRules`, `TestNobodyIsAskedThroughAnAgentsLink`). Extends
[ADR 0059](0059-no-run-writes-what-a-later-run-loads.md) to what `fs.write` grants.

## Context

A run is granted the place that an `fs.write` entry's path leads to, links followed. Rules name folders beside the
folder that holds them: `./`, and `./.tego/claude/`, `./.tego/cache/` and `./node_modules/` in it. A name in a folder
the agent may write is the agent's to change, a link included. What one run leaves there must not decide where the next
one may write: the rules decide that. An entry that names a protected place also opens it (R20, ADR 0043 D3, ADR 0071),
which is how a person lets an agent write there, so what one run leaves must not name such a place either.

## Decision

1. For each entry the compile reads the links on the way of its path, as it does for the paths Tego protects. A link is
   an agent's when the folder it is in is reached by an entry of the same rules, lies in the scope of a question
   (`fs.ask`), or lies where an agent under other rules in the person's registry may write: in their project, or in a
   folder that their file's own `fs.write` and `fs.ask` entries name outside of it. The other rules are read only when
   there is a link on the way. Places are compared as files, so a second name of a folder (a bind mount) counts.
2. An entry whose way goes through such a link gives nothing of its own. Where an entry with no such link covers the
   place it leads to, it is left out of the rules, with a note (`redundant-rule`): the other entry decides there, with
   everything the rules hold back beneath it. Elsewhere the rules are refused (`contradiction`), and the message names
   the link, the place and what to do.
3. An entry that lies beneath another by its path and not by its place is treated alike when no link is found on its
   way: a run that works in the same folder may have changed the name since the place was read.
4. An entry at or below the working directory's `.tego` is granted only as it is there. A link on its way below the
   working directory is refused, whoever made it. The next run makes a folder again that is gone.
5. A link that only the person can change stays usable. A folder the rules name is given by its own entry, whatever leads
   there.
6. `fs.ask` entries stay as they are: the question names the place a write would reach.
7. `tego setup` writes no entry for a tool's folder (`node_modules`, `target`, `.venv`) that is a link in a project it
   gives whole. A second checkout that shares `node_modules` this way starts, and the shared folder is not written until
   the person names it.
8. An exec entry (`exec.allow`, `exec.ask`, a server's program) carries read access at tier `landlock`. One whose way goes
   through a link of an agent's and leads at, above or into a place the rules hide is refused. A program or a folder of
   programs elsewhere stays usable that way (`.venv/bin/python`): what the agent may start through a file it can
   overwrite is the author's choice and is warned of (`exec-writable`).
9. A `unix:` entry of `net.allow` whose way goes through a link of an agent's, to a place outside what the rules let it
   write, is refused.
10. A written `fs.deny_read`, `fs.ask_read` or `fs.deny_write` entry that goes through a link of an agent's holds the
    place the link leads to when the run starts. It is warned of (`linked-deny`), with the place to name instead.
11. A name is linked to its project's folder by path. Where the way to that folder goes through a link that an agent
    under other rules may have made (1), the name has no project until the person links it again: `tego claude` there
    shows its first screen, with the folder it is and the link. The folder is then kept with its links followed, so the
    person is asked once. `TEGO_YES=1` does not answer it, and `tego run` by that name stops and says what helps.

## Consequences

- Rules that name a folder through such a link, where it leads out of what they let the agent write, compiled before and
  are refused now. The repair is to name the folder it leads to. A person who opened a protected place through such a
  link names the place itself now.
- Rules used by their path alone, which are in no registry, are not known to the others: what their agent may write in a
  project does not count for the rules of that project. Nor does what other rules take from a profile (`extends:`) and
  give outside of their project.
- Nothing is granted that was not granted before, and a run pays nothing for it: the check is the compile's. Between the
  compile and the run's own open of the place, the opened folder must still be the one the compile read, as before.
