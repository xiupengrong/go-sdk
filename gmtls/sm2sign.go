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
	cryptoRand "crypto/rand"
	"errors"
	"io"
	"math/big"

	"github.com/tjfoc/gmsm/sm2"
)

var sm2One = big.NewInt(1)

// signDigest 用私钥对摘要 digest 做 SM2 签名，返回 DER 编码的 (r, s)。
// 它与 GB/T 32918 的消息签名的区别是不计算 ZA：节点对 CertificateVerify 里的签名
// 按“对握手消息摘要直接签名”验证，而对 ServerKeyExchange 里的签名按带 ZA 的
// 消息签名验证。
func signDigest(priv *sm2.PrivateKey, digest []byte, random io.Reader) ([]byte, error) {
	if priv == nil || priv.D == nil || priv.Curve == nil || !priv.Curve.IsOnCurve(priv.X, priv.Y) {
		return nil, errors.New("gmtls: invalid SM2 private key")
	}
	e := new(big.Int).SetBytes(digest)
	n := priv.Curve.Params().N
	d1 := new(big.Int).Add(priv.D, sm2One)
	d1Inv := new(big.Int).ModInverse(d1, n)
	if d1Inv == nil {
		return nil, errors.New("gmtls: SM2 private key is not usable for signing")
	}
	for {
		k, err := cryptoRand.Int(random, new(big.Int).Sub(n, sm2One))
		if err != nil {
			return nil, err
		}
		if k.Sign() == 0 {
			continue
		}
		x1, _ := priv.Curve.ScalarBaseMult(k.Bytes())
		r := new(big.Int).Add(x1, e)
		r.Mod(r, n)
		if r.Sign() == 0 || new(big.Int).Add(r, k).Cmp(n) == 0 {
			continue
		}
		s := new(big.Int).Mul(priv.D, r)
		s.Sub(k, s)
		s.Mul(s, d1Inv)
		s.Mod(s, n)
		if s.Sign() == 0 {
			continue
		}
		return sm2.SignDigitToSignData(r, s)
	}
}
