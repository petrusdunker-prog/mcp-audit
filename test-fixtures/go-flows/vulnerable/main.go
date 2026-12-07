// Fixture (read as text only, never compiled): Go MCP tools whose input
// reaches a shell, a file path or an outbound request. Every tool here must
// be flagged.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	s := server.NewMCPServer("go-vulnerable", "0.0.1")
	pingTool := mcp.NewTool("ping_host",
		mcp.WithDescription("Ping a host."),
		mcp.WithString("host", mcp.Required()),
	)
	s.AddTool(pingTool, pingHandler)
	s.AddTool(mcp.NewTool("read_config", mcp.WithDescription("Read a config file.")), readConfig)
	s.AddTool(mcp.NewTool("probe_url", mcp.WithDescription("Probe a URL.")), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		target := request.GetString("target", "")
		resp, err := http.Get(target)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return mcp.NewToolResultText(resp.Status), nil
	})
	_ = server.ServeStdio(s)
}

func runShell(line string) (string, error) {
	out, err := exec.Command("bash", "-c", line).CombinedOutput()
	return string(out), err
}

func pingHandler(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	host, err := req.RequireString("host")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, _ := runShell(fmt.Sprintf("ping -c 1 %s", host))
	return mcp.NewToolResultText(out), nil
}

func readConfig(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := req.GetString("name", "app.yaml")
	data, err := os.ReadFile("/etc/myapp/" + name)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(data)), nil
}

// Official go-sdk style: typed arguments.
type CleanArgs struct {
	Dir string `json:"dir"`
}

func cleanDir(ctx context.Context, req *sdk.CallToolRequest, args CleanArgs) (*sdk.CallToolResult, any, error) {
	if err := os.RemoveAll(args.Dir); err != nil {
		return nil, nil, err
	}
	return &sdk.CallToolResult{}, nil, nil
}
