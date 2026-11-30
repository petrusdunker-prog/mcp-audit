// Fixture (read as text only, never run): a class-based server whose
// dispatcher passes tool input to private methods that build shell commands.
import { execSync } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

class GitServer {
  private server = new Server({ name: "class", version: "0.0.1" }, { capabilities: { tools: {} } });

  constructor() {
    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const args = request.params.arguments as { repoPath: string; branch: string };
      switch (request.params.name) {
        case "last_commit":
          return { content: [{ type: "text", text: this.getLastCommit(args.repoPath, args.branch) }] };
        default:
          return { content: [{ type: "text", text: this.#count(args.branch) }] };
      }
    });
  }

  private getLastCommit(repoPath: string, branch: string) {
    return execSync(`cd "${repoPath}" && git log -1 ${branch}`, { encoding: "utf8" });
  }

  #count = (branch: string) => execSync(`git rev-list --count ${branch}`, { encoding: "utf8" });

  private safeStatus() {
    return execSync("git status", { encoding: "utf8" });
  }
}

new GitServer();
