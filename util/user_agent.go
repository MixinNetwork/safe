package util

import (
	"fmt"

	"github.com/MixinNetwork/bot-api-go-client/v4"
	"github.com/fox-one/mixin-sdk-go/v3"
)

func SetMixinUserAgent(role, version string) {
	ua := fmt.Sprintf("Mixin Safe %s (%s)", role, version)
	mixin.GetRestyClient().SetHeader("User-Agent", ua)
	bot.SetUserAgent(ua)
}
