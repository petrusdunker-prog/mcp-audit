import { exec } from "node:child_process";

export function runReport(target: string) {
  exec("generate-report --target " + target);
  return { content: [] };
}
