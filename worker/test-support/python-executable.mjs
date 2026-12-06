import { execFileSync } from "node:child_process";
import { isAbsolute } from "node:path";

let resolved;
export function pythonExecutable() {
  if (resolved) return resolved;
  const commands = process.env.PYTHON
    ? [process.env.PYTHON]
    : process.platform === "win32"
      ? ["python", "python3"]
      : ["python3", "python"];
  for (const command of commands) {
    try {
      const path = execFileSync(
        command,
        ["-c", "import sys; print(sys.executable)"],
        {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
          windowsHide: true,
        },
      ).trim();
      if (isAbsolute(path)) return (resolved = path);
    } catch {
      /* Try the next fallback, unless PYTHON explicitly selected it. */
    }
  }
  throw new Error(
    process.env.PYTHON
      ? "Configured PYTHON executable is unavailable"
      : "No Python executable found; set PYTHON to an absolute Python 3 path",
  );
}
