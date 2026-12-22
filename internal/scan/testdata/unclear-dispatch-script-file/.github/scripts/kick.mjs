import { Octokit } from "@octokit/rest";
const kit = new Octokit({ auth: process.env.GH_TOKEN });
const [owner, repo] = process.env.GITHUB_REPOSITORY.split("/");
await kit.request(`POST /repos/${owner}/${repo}/dispatches`, { event_type: process.env.KIND });
