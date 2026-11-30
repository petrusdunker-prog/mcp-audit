import { runReport } from "./tools/report.js";

export async function handleTool(name: string, args: Record<string, unknown>) {
  if (name === "report") return runReport(args.target as string);
  return { content: [] };
}
