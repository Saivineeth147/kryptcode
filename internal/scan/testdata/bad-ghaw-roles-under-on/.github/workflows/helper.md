---
on:
  issues:
    types: [opened]
  roles: all
  skip-if-no-match: "is:issue is:open"
engine: copilot
permissions:
  contents: read
safe-outputs:
  add-comment:
---
Label the new issue.
