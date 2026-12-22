const { data } = await github.rest.repos.getCollaboratorPermissionLevel({ owner, repo, username });
core.setOutput("ok", ["admin", "write"].includes(data.permission) ? "true" : "false");
