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
  return info;
}
