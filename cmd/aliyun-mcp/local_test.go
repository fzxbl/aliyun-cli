package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestLocalMCP runs the production HTTP handler with a local CLI double for the
// cross-repository harness. Neither the port nor the CLI override is in production.
func TestLocalMCP(t *testing.T) {
	port, cli := os.Getenv("ALIYUN_TEST_PORT"), os.Getenv("ALIYUN_TEST_CLI")
	if port == "" && cli == "" {
		return
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || !filepath.IsAbs(cli) {
		t.Fatal("need ALIYUN_TEST_PORT and absolute ALIYUN_TEST_CLI")
	}
	s := serviceFromEnv()
	if s.mode != "ak" || s.infra == nil {
		t.Fatal("managed AK mode required")
	}
	s.cli = cli
	t.Fatal(http.ListenAndServe("127.0.0.1:"+port, s.routes()))
}
