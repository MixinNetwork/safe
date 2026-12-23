package util

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	bot "github.com/MixinNetwork/bot-api-go-client/v4"
	mixin "github.com/fox-one/mixin-sdk-go/v3"
	"github.com/stretchr/testify/require"
)

func TestSetTestUserAgent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.UserAgent())
	}))
	t.Cleanup(server.Close)
	bot.SetBaseUri(server.URL)
	t.Cleanup(func() { bot.SetBaseUri(bot.DefaultApiHost) })

	botUserAgent := func(t *testing.T) string {
		t.Helper()
		body, err := bot.RequestWithUser(t.Context(), http.MethodGet, "/", nil, nil)
		require.NoError(t, err)
		return string(body)
	}
	client := mixin.GetRestyClient()
	previousHeader := client.Header.Get("User-Agent")
	previousBotHeader := botUserAgent(t)
	t.Cleanup(func() {
		client.SetHeader("User-Agent", previousHeader)
		bot.SetUserAgent(previousBotHeader)
	})

	for _, tc := range []struct {
		name, role, version, want string
	}{
		{"release", "Keeper", " v1.2.3\n", "Mixin Safe Keeper (v1.2.3)"},
		{"missing VERSION", "Observer", "", "Mixin Safe Observer (test)"},
		{"missing git", "Signer", "v1.2.3-COMMIT\n", "Mixin Safe Signer (v1.2.3-test)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "util")
			require.NoError(t, os.Mkdir(dir, 0o700))
			t.Chdir(dir)
			t.Setenv("PATH", "")
			if tc.version != "" {
				err := os.WriteFile(filepath.Join(root, "VERSION"), []byte(tc.version), 0o600)
				require.NoError(t, err)
			}

			SetTestUserAgent(tc.role)
			require.Equal(t, tc.want, client.Header.Get("User-Agent"))
			require.Equal(t, tc.want, botUserAgent(t))
		})
	}
}
