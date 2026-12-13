// Run with go run /path/to/artex-smoke.go from the pinned ARTEX checkout.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Autumn-27/artex/mcphttp"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := mcphttp.New(ctx, "vedas", os.Getenv("VEDAS_SMOKE_URL"),
		map[string]string{"Authorization": "Bearer " + os.Getenv("VEDAS_TOKEN")}, false, 5)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	tools, err := client.Tools(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if len(tools) != 19 {
		log.Fatalf("tools/list returned %d tools; expected 19", len(tools))
	}
	result, err := client.Call(ctx, "health_status", map[string]any{})
	if err != nil {
		log.Fatal(err)
	}
	var response struct {
		OK     bool `json:"ok"`
		Result struct {
			Storage string `json:"storage"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(result), &response); err != nil ||
		!response.OK || response.Result.Storage != "ready" {
		log.Fatal("health_status did not report ready storage")
	}
	fmt.Printf("ARTEX MCP client initialized, listed %d tools and called health_status\n", len(tools))
}
