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

package gmtls

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// 期望值由 OpenSSL 3.2.4 的 TLS1-PRF（digest=SM3）独立生成：
// openssl kdf -keylen <len> -kdfopt digest:SM3 -kdfopt hexsecret:<secret> -kdfopt hexseed:<seed> TLS1-PRF
func TestPRF(t *testing.T) {
	cases := []struct {
		name, secret, seed, want string
	}{
		{
			"master secret length", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"616263", "D1C9BABF1AC259FD114CCD0B2151B64029CEFB72AC7497CBCA1B73B7D334E249CF9D4D61FF082C8BDE529B6E213802EB",
		},
		{
			"key expansion", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
			"6b657920657870616e73696f6e" + repeat("aa", 32) + repeat("bb", 32),
			"47DAE3E5B575B6763868CE078EFA5A3E10B2C731C0066B0FE723B0FC59F6A4E61588DF848865E2F15371D6F8D346EED69A64C33223BAE3F0171FB62D8C5D0F31ED3D15D1D9D31F13924CA2A86C82718253A6AB3A63E214018C6F21605B05046147BD7B4A8C10B71D8BD6FEC4FE83256E6B698D52AAE91EFB4530B3670C532EAC",
		},
		{
			"finished", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
			"636c69656e742066696e6973686564" + repeat("cc", 32),
			"96EF930946089AB5EEE14329",
		},
		{
			"exactly one block", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"616263", "D1C9BABF1AC259FD114CCD0B2151B64029CEFB72AC7497CBCA1B73B7D334E249",
		},
		{
			"exactly two blocks", "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"616263", "D1C9BABF1AC259FD114CCD0B2151B64029CEFB72AC7497CBCA1B73B7D334E249CF9D4D61FF082C8BDE529B6E213802EB497446A83ADB42B4F1E001402698F2E4",
		},
		{
			"premaster secret", "0303" + repeat("11", 46),
			"6d617374657220736563726574" + repeat("10", 32) + repeat("20", 32),
			"6A7CF68A4C7078FF783E104764BED3F94A5CF67C85BC88FD12C8B09014EF716F4770F175305098A7D3E477A7738545C4",
		},
		{
			"secret longer than hash block", bytesHex(100),
			"616263", "E7C1BA67E56F5C3BCDB64C82CB91E6FE31B5665EF8B3AD912DF2D0F6E3E1093A343BE98731B68AE0A59326AB95C2C618",
		},
		{
			"one byte secret", "00",
			"616263", "B9C3AE73F5A159599D4A085332ABF83D694F558C10EAAD37895EC37D0FB74F72F4267E44004C39CE003F212630723E05234DCBB53AB746216E2A2D2F34D5ED3EF4E10DAC2FF083314F2C2BB91DC483B09E4097053339304E7C4882FC78D667EE",
		},
		{
			"secret as long as hash block", bytesHex(64),
			repeat("dd", 200), "6ED2D5E56FD094C99C476934CA5C3B1D62BCBD2337B47DD7E39464472E635FCE7F03577F4281955E05B7BC18018CEEE951CE7345598DF6773FBB0CA8BB0B5BEF979A62DBCE7378EC655D1D56AEB018A525388754BB51DA8FF775D0DE5A25C280C9C43CAA",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			secret, err := hex.DecodeString(c.secret)
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(c.seed)
			if err != nil {
				t.Fatal(err)
			}
			want, err := hex.DecodeString(c.want)
			if err != nil {
				t.Fatal(err)
			}
			got := prf(secret, seed, len(want))
			if !bytes.Equal(got, want) {
				t.Fatalf("prf mismatch: got %X, want %X", got, want)
			}
		})
	}
}

func TestPRFDoesNotAliasInput(t *testing.T) {
	secret := []byte{1, 2, 3, 4}
	seed := []byte{5, 6, 7, 8}
	got := prf(secret, seed, 32)
	if !bytes.Equal(secret, []byte{1, 2, 3, 4}) || !bytes.Equal(seed, []byte{5, 6, 7, 8}) {
		t.Fatal("prf modified its inputs")
	}
	if len(got) != 32 {
		t.Fatalf("prf returned %d bytes, want 32", len(got))
	}
}

// repeat 返回十六进制串 s 重复 n 次。
func repeat(s string, n int) string {
	return strings.Repeat(s, n)
}

// bytesHex 返回字节 0..n-1 的十六进制串。
func bytesHex(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return hex.EncodeToString(b)
}
