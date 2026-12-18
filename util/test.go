package util

import (
	"context"
	"os"
	"os/exec"
	"strings"
)

type contextKeyTyp string

const (
	contextKeyEnvironment = contextKeyTyp("environment")
)

// Match the Makefile's version without rewriting VERSION during tests.
func SetTestUserAgent(role string) {
	data, err := os.ReadFile("../VERSION")
	if err != nil {
		SetMixinUserAgent(role, "test")
		return
	}
	version := strings.TrimSpace(string(data))
	if strings.Contains(version, "COMMIT") {
		commit, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
		if err != nil {
			commit = []byte("test")
		}
		version = strings.ReplaceAll(version, "COMMIT", strings.TrimSpace(string(commit)))
	}
	SetMixinUserAgent(role, version)
}

func EnableTestEnvironment(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKeyEnvironment, "test")
}

func CheckTestEnvironment(ctx context.Context) bool {
	val := ctx.Value(contextKeyEnvironment)
	if val == nil {
		return false
	}
	env, ok := val.(string)
	return ok && env == "test"
}
