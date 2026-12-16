package keeper

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MixinNetwork/bot-api-go-client/v4"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/mtg"
	"github.com/fox-one/mixin-sdk-go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeeperAssetLookupDecodesResponses(t *testing.T) {
	ua := mixin.GetRestyClient().Header.Get("User-Agent")
	require.True(t, strings.HasPrefix(ua, "Mixin Safe Keeper ("))
	require.NotContains(t, ua, "COMMIT")
	for _, test := range []struct {
		name    string
		body    string
		failure bool
		found   bool
	}{
		{"invalid JSON", `{`, true, false},
		{"missing asset", `{"error":{"code":404}}`, true, false},
		{"valid asset", `{"data":{"asset_id":"c6d0c728-2624-429b-8e0d-d9d19b6592fa","chain_id":"c6d0c728-2624-429b-8e0d-d9d19b6592fa"}}`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, ua, r.UserAgent())
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			bot.SetBaseUri(server.URL)
			defer bot.SetBaseUri(bot.DefaultApiHost)
			node := &Node{conf: &Configuration{MTG: &mtg.Configuration{}}}
			node.conf.MTG.App.SessionPrivateKey = strings.Repeat("0", 64)
			asset, err := node.fetchMixinAsset(t.Context(), common.SafeBitcoinChainId)
			if test.failure {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if test.found {
				require.NotNil(t, asset)
				require.Equal(t, common.SafeBitcoinChainId, asset.AssetId)
				require.Equal(t, byte(common.SafeChainBitcoin), asset.Chain)
			} else {
				require.Nil(t, asset)
			}
		})
	}
}

func TestFetchAssetMetaHonorsCanceledContext(t *testing.T) {
	store, err := OpenSQLite3Store(t.TempDir() + "/keeper.sqlite3")
	require.NoError(t, err)
	defer store.Close()
	node := &Node{store: store}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = node.fetchAssetMeta(ctx, "missing")
	require.ErrorIs(t, err, context.Canceled)
}
