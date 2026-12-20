#!/usr/bin/env sh
# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0
#
# Create or update the repository's labels (docs/maintainers/LABELS.md).
# Run once at launch: sh scripts/labels.sh
set -eu
repo="${REPO:-Saivineeth147/kryptcode}"
label() { gh label create "$1" --repo "$repo" --color "$2" --description "$3" --force; }
label "bug" d73a4a "Something does not work as documented"
label "enhancement" a2eeef "New capability or change"
label "needs-triage" fbca04 "New, not yet looked at"
label "good first issue" 7057ff "Small and well described"
label "help wanted" 008672 "Maintainers would welcome a PR"
label "security" b60205 "Security hardening"
label "security-sensitive" e11d21 "Touches secrets, OAuth, CA or the request pipeline"
label "area/proxy" c5def5 "Request pipeline"
label "area/secrets" c5def5 "Secret store and redaction"
label "area/oauth" c5def5 "OAuth broker"
label "area/policy" c5def5 "Rules and matching"
label "area/config" c5def5 "Config and examples"
label "area/cli" c5def5 "Command line"
label "area/ci" c5def5 "CI, release, tooling"
label "docs" 0075ca "Documentation"
label "dependencies" 0366d6 "Dependency updates"
label "stale" ededed "No activity; closes soon"
label "pinned" 000000 "Never goes stale"
label "breaking" b60205 "Changes config or CLI behavior"
