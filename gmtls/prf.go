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

import "github.com/tjfoc/gmsm/sm3"

// SM3 的分组长度与摘要长度；HMAC-SM3 的密钥按分组长度填充。
const (
	sm3BlockSize  = 64
	sm3DigestSize = 32
)

// hmacSM3 按 RFC 2104 计算 HMAC-SM3。
func hmacSM3(key []byte, data ...[]byte) []byte {
	var n int
	for _, d := range data {
		n += len(d)
	}
	buf := make([]byte, 0, n)
	for _, d := range data {
		buf = append(buf, d...)
	}
	k := make([]byte, sm3BlockSize)
	if len(key) > sm3BlockSize {
		copy(k, sm3.Sm3Sum(key))
	} else {
		copy(k, key)
	}
	ipad := make([]byte, sm3BlockSize)
	opad := make([]byte, sm3BlockSize)
	for i := range k {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	inner := sm3.Sm3Sum(append(ipad, buf...))
	return sm3.Sm3Sum(append(opad, inner...))
}

// prf 是国密套件使用的 TLS 伪随机函数：只以 SM3 为摘要的 P_hash。
func prf(secret, seed []byte, length int) []byte {
	out := make([]byte, 0, length+sm3DigestSize)
	a := hmacSM3(secret, seed)
	for len(out) < length {
		h := hmacSM3(secret, append(append([]byte{}, a...), seed...))
		out = append(out, h...)
		a = hmacSM3(secret, a)
	}
	return out[:length]
}

func sm3Sum(data ...[]byte) []byte {
	var n int
	for _, d := range data {
		n += len(d)
	}
	buf := make([]byte, 0, n)
	for _, d := range data {
		buf = append(buf, d...)
	}
	return sm3.Sm3Sum(buf)
}
