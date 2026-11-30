import { execSync } from "node:child_process";

export async function archive(folder: string) {
  execSync(`tar -czf out.tgz ${folder}`);
}
