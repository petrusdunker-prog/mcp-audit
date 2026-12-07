// Fixture (read as text only, never compiled): the same tools written
// safely. Nothing here may be flagged critical or high.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const configRoot = "/etc/myapp"

func main() {
	s := server.NewMCPServer("go-fixed", "0.0.1")
	s.AddTool(mcp.NewTool("ping_host", mcp.WithDescription("Ping a host.")), pingHandler)
	s.AddTool(mcp.NewTool("read_config", mcp.WithDescription("Read a config file.")), readConfig)
	s.AddTool(mcp.NewTool("repo_info", mcp.WithDescription("Info about a GitHub repo.")), repoInfo)
	_ = server.ServeStdio(s)
}

func pingHandler(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	host, err := req.RequireString("host")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	// No shell: the host is one argument to a fixed program.
	out, _ := exec.CommandContext(ctx, "ping", "-c", "1", host).CombinedOutput()
	return mcp.NewToolResultText(string(out)), nil
}

func readConfig(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := req.GetString("name", "app.yaml")
	full, err := filepath.Abs(filepath.Join(configRoot, name))
	if err != nil || !strings.HasPrefix(full, configRoot+string(filepath.Separator)) {
		return mcp.NewToolResultError("outside the config folder"), nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

func repoInfo(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	repo := req.GetString("repo", "")
	// The host is fixed; input only picks the path.
	resp, err := http.Get(fmt.Sprintf("https://api.github.com/repos/%s", repo))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return mcp.NewToolResultText(resp.Status), nil
}
