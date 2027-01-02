// Deliberately unsafe, never run: Semgrep must report detect-child-process.
import { exec } from "child_process";

export function list(folder: string) {
  exec(`ls ${folder}`);
}
