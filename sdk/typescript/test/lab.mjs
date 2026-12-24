// Starts sdk/testlab/lab.py (a real kryptcode in front of a fake model API) and reads its settings.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline";

const here = path.dirname(fileURLToPath(import.meta.url));
const labPy = path.resolve(here, "../../testlab/lab.py");

export async function startLab(host = "127.0.0.1") {
  const py = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  const child = spawn(py, [labPy, "--host", host], { stdio: ["pipe", "pipe", "inherit"] });
  const rl = createInterface({ input: child.stdout });
  const info = await new Promise((resolve, reject) => {
    rl.once("line", (l) => resolve(JSON.parse(l)));
    child.once("exit", (code) => reject(new Error(`lab exited (${code})`)));
  });
  process.env.KRYPTCODE_BIN = info.bin;
  info.stop = () => new Promise((resolve) => {
    child.once("exit", resolve);
    child.stdin.end();
  });
  info.seen = async () => (await (await fetch(info.control + "/seen")).json());
  info.reset = async () => { await fetch(info.control + "/reset"); };
  info.audit = () => {
    try {
      return readFileSync(info.audit_log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
    } catch {
      return [];
    }
  };
  // The gateway writes a request's line after it answers, so wait until no new line has come for a moment.
  const settled = async (least) => {
    const end = Date.now() + 5000;
    let last = -1;
    let since = Date.now();
    while (Date.now() < end) {
      const n = info.audit().length;
      if (n !== last) [last, since] = [n, Date.now()];
      else if (n >= least && Date.now() - since >= 150) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    return info.audit();
  };
  /** How many lines the audit log has once it is quiet. */
  info.auditSize = async () => (await settled(0)).length;
  /** The lines after the first `n`, once at least `count` are there and the log is quiet. */
  info.auditSince = async (n, count = 1) => (await settled(n + count)).slice(n);
  return info;
}
