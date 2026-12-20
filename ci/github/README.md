# CI and bot configs (switched off until launch)

GitHub only runs workflows from `.github/workflows` and only reads Dependabot from `.github/dependabot.yml`. These files live here so nothing runs before the project goes public. The test workflow, `ci.yml`, is the exception: it already runs from `.github/workflows`. On launch day, `make enable-ci` moves them into place; see `docs/maintainers/LAUNCH.md`.

Until then, `make check` runs the same checks on a developer machine.
