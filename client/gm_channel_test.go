// Copyright FISCO-BCOS go-sdk
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package client_test

import (
	"context"
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FISCO-BCOS/go-sdk/client"
	"github.com/FISCO-BCOS/go-sdk/conf"
)

// TestGMChannel 用一份 toml 配置走 conf → client → conn → gmtls 连上一台国密节点。
// 它需要真实的节点与 SDK 证书，默认跳过，设置下面三个环境变量后才会运行：
//
//	FISCO_GM_CHANNEL_NODE  节点的 channel 地址（host:port），节点的 sm_crypto_channel 已开启
//	FISCO_GM_SDK_DIR       国密版 build_chain 给 SDK 签发证书的目录，里面有
//	                       gmca.crt、gmsdk.crt、gmsdk.key、gmensdk.crt
//	FISCO_GM_CHAIN_ID      链 ID
//
// 例如：
//
//	FISCO_GM_CHANNEL_NODE=127.0.0.1:20200 FISCO_GM_SDK_DIR=./sdk FISCO_GM_CHAIN_ID=1 \
//	  go test -count=1 -run TestGMChannel -v ./client/
func TestGMChannel(t *testing.T) {
	node, dir, chainID := os.Getenv("FISCO_GM_CHANNEL_NODE"), os.Getenv("FISCO_GM_SDK_DIR"), os.Getenv("FISCO_GM_CHAIN_ID")
	if node == "" || dir == "" || chainID == "" {
		t.Skip("FISCO_GM_CHANNEL_NODE, FISCO_GM_SDK_DIR and FISCO_GM_CHAIN_ID are not all set")
	}
	file := func(name string) string { return filepath.Join(dir, name) }
	config := fmt.Sprintf(`
[Network]
	Type = "channel"
	SmChannel = true
	CAFile = %q
	Cert = %q
	Key = %q
	EnCert = %q

	[[Network.Connection]]
	NodeURL = %q
	GroupID = 1

[Account]
	DynamicKey = true

[Chain]
	ChainID = %s
	SMCrypto = true
`, file("gmca.crt"), file("gmsdk.crt"), file("gmsdk.key"), file("gmensdk.crt"), node, chainID)
	configFile := filepath.Join(t.TempDir(), "config.toml")
	if err := ioutil.WriteFile(configFile, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	configs, err := conf.ParseConfigFile(configFile)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	c, err := client.Dial(&configs[0])
	if err != nil {
		t.Fatalf("dial %s over the GM channel: %v", node, err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	version, err := c.GetClientVersion(ctx)
	if err != nil {
		t.Fatalf("GetClientVersion: %v", err)
	}
	if !strings.Contains(strings.ToLower(version.FiscoBcosVersion), "gm") {
		t.Errorf("node version %q does not look like a GM build", version.FiscoBcosVersion)
	}
	if _, err := c.GetBlockNumber(ctx); err != nil {
		t.Fatalf("GetBlockNumber: %v", err)
	}
}
