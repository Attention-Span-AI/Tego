# License texts

This repository is AGPL-3.0-only (ADR 0184). It has no kernel programs in this edition; earlier versions have them, under
`GPL-2.0-only OR BSD-2-Clause` (ADR 0012).
The root [LICENSE](../LICENSE) contains the GNU Affero General Public License, version 3. The corresponding
GPL-2.0 and BSD texts are here. `Apache-2.0.txt` is the licence the releases up to v0.2.0-rc.7 were published under,
kept for them and for what was contributed under it. The libbpf headers those versions carry have a separate
`LGPL-2.1 OR BSD-2-Clause` declaration; their alternative LGPL text is included too.
`Lucide.txt` is the licence of the dashboard's icons, and `Anton.txt` (SIL Open Font License 1.1) the licence of
its headline font.

Sources: [AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.txt) (the root LICENSE, byte for byte),
[Apache](https://www.apache.org/licenses/LICENSE-2.0.txt),
[SPDX GPL-2.0-only](https://github.com/spdx/license-list-data/blob/main/text/GPL-2.0-only.txt),
[SPDX BSD-2-Clause](https://github.com/spdx/license-list-data/blob/main/text/BSD-2-Clause.txt),
[SPDX LGPL-2.1-only](https://github.com/spdx/license-list-data/blob/main/text/LGPL-2.1-only.txt).
The GPL and LGPL texts are complete license templates, and their bracketed example
copyright fields name no one. Source files and third-party notices remain
authoritative for attribution.

[THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt) copies notices from the
versions linked into the release binaries, and holds the notices of what they
embed. Update it when a shipped dependency, an embedded asset or the toolchain
changes. The release includes these files in a checksummed license archive
alongside the raw binaries. The tego and tego-control
binaries embed the texts and the notices too, and `tego licenses` and
`tego-control licenses` print them.
