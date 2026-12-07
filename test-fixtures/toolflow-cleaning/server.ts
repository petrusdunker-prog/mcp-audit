// Fixture (read as text only, never run): values that come FROM tool input
// but can't carry it into a sink (clean), next to look-alikes that still can
// (must be flagged).
import { exec, execFile } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "cleaning", version: "0.0.1" });

const THEMES = { dark: "themes/dark.css", light: "themes/light.css" } as const;
const EDITORS = ["code", "vim", "nano"];

// Returns only table entries or a constant, never its parameter.
function themeFile(theme: string): string {
  const f = THEMES[theme as keyof typeof THEMES];
  return f ?? THEMES.dark;
}
// Returns its parameter: NOT clean.
function themeFileLoose(theme: string): string {
  return THEMES[theme as keyof typeof THEMES] ?? `themes/${theme}.css`;
}
// Encodes input into the query string of a fixed URL.
function deepLink(params: Record<string, string>): string {
  const u = new URL("notesapp://x-callback-url/open");
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return u.toString();
}
// Input picks the base: NOT clean.
function linkTo(base: string, id: string): string {
  const u = new URL(base);
  u.searchParams.set("id", id);
  return u.href;
}

// CLEAN 1: table lookup through a helper.
server.tool("apply_theme", { theme: z.string() }, async ({ theme }) => {
  exec(`cp ${themeFile(theme)} ./active.css`);
  return { content: [] };
});
// FLAGGED 1: helper can return the input.
server.tool("apply_theme_loose", { theme: z.string() }, async ({ theme }) => {
  exec(`cp ${themeFileLoose(theme)} ./active.css`);
  return { content: [] };
});
// CLEAN 2: index a literal list directly.
server.tool("open_editor", { which: z.number() }, async ({ which }) => {
  exec(`${EDITORS[which]} README.md`);
  return { content: [] };
});
// CLEAN 3: encoded URL builder with a fixed base.
server.tool("open_note", { title: z.string(), folder: z.string() }, async ({ title, folder }) => {
  exec(`open "${deepLink({ title, folder })}"`);
  return { content: [] };
});
// FLAGGED 2: the input chooses the base URL.
server.tool("open_link", { base: z.string(), id: z.string() }, async ({ base, id }) => {
  exec(`open "${linkTo(base, id)}"`);
  return { content: [] };
});
// CLEAN 4: single quotes escaped for a single-quoted PowerShell string.
server.tool("toast", { message: z.string() }, async ({ message }) => {
  const safe = message.replace(/'/g, "''");
  execFile("powershell", ["-Command", `New-BurntToastNotification -Text '${safe}'`]);
  return { content: [] };
});
// FLAGGED 3: escaping " with a backslash doesn't stop $(...) in a shell.
server.tool("say", { text: z.string() }, async ({ text }) => {
  const quoted = text.replace(/"/g, '\\"');
  exec(`say "${quoted}"`);
  return { content: [] };
});
// CLEAN 5 + FLAGGED 4: the program is fixed per entry, the argument is input.
server.tool("play", { file: z.string() }, async ({ file }) => {
  const players = [
    { cmd: "mpv", args: ["--no-video", file] },
    { cmd: "ffplay", args: ["-nodisp", file] },
  ];
  for (const p of players) {
    execFile(p.cmd, p.args);
    exec(`${p.cmd} ${p.args.join(" ")}`);
  }
  return { content: [] };
});
