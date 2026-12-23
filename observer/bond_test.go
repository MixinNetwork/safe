package observer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MixinNetwork/bot-api-go-client/v4"
	"github.com/MixinNetwork/safe/common"
	"github.com/fox-one/mixin-sdk-go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mockObserverAssetAPI(t *testing.T, node *Node, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	// The Bot SDK shares its API endpoint across all tests in this process.
	bot.SetBaseUri(server.URL)
	t.Cleanup(func() { bot.SetBaseUri(bot.DefaultApiHost) })
	node.conf.App.SessionPrivateKey = strings.Repeat("0", 64)
}

func TestObserverAssetLookupDecodesResponses(t *testing.T) {
	ua := mixin.GetRestyClient().Header.Get("User-Agent")
	require.True(t, strings.HasPrefix(ua, "Mixin Safe Observer ("))
	require.NotContains(t, ua, "COMMIT")
	for _, test := range []struct {
		name    string
		body    string
		failure bool
		assetID string
	}{
		{"missing asset", `{"data":null}`, false, ""},
		{"asset not listed", `{"error":{"code":404}}`, false, ""},
		{"malformed JSON", `{`, true, ""},
		{"valid asset", fmt.Sprintf(`{"data":{"asset_id":%q,"chain_id":%q}}`, common.SafeBitcoinChainId, common.SafeBitcoinChainId), false, common.SafeBitcoinChainId},
	} {
		t.Run(test.name, func(t *testing.T) {
			node := &Node{conf: &Configuration{}}
			mockObserverAssetAPI(t, node, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, ua, r.UserAgent())
				fmt.Fprint(w, test.body)
			})
			asset, err := node.fetchMixinAsset(t.Context(), common.SafeBitcoinChainId)
			if test.failure {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if test.assetID == "" {
				require.Nil(t, asset)
			} else {
				require.NotNil(t, asset)
				require.Equal(t, test.assetID, asset.AssetId)
				require.Equal(t, byte(common.SafeChainBitcoin), asset.Chain)
			}
		})
	}
}
