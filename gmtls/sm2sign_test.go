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
	"crypto/rand"
	"testing"

	"github.com/tjfoc/gmsm/sm2"
	"github.com/tjfoc/gmsm/sm3"
)

func TestSignDigestVerifiesWithGMSM(t *testing.T) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sm3.Sm3Sum([]byte("handshake messages"))
	sig, err := signDigest(priv, digest, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := sm2.SignDataToSignDigit(sig)
	if err != nil {
		t.Fatalf("signature is not DER encoded: %v (len %d)", err, len(sig))
	}
	if len(sig) > 72 {
		t.Fatalf("signature length %d exceeds the 72 bytes a node accepts", len(sig))
	}
	if !sm2.Verify(&priv.PublicKey, digest, r, s) {
		t.Fatal("gmsm rejects the signature over the digest")
	}

	tampered := append([]byte{}, digest...)
	tampered[0] ^= 0x80
	if sm2.Verify(&priv.PublicKey, tampered, r, s) {
		t.Fatal("signature verifies against a different digest")
	}
	if len(digest) != sm3DigestSize {
		t.Fatal("digest was modified")
	}
}

func TestSignDigestIsRandomized(t *testing.T) {
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sm3.Sm3Sum([]byte("handshake messages"))
	first, err := signDigest(priv, digest, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		next, err := signDigest(priv, digest, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(first, next) {
			t.Fatal("two signatures over the same digest are identical: k is not random")
		}
		r, s, err := sm2.SignDataToSignDigit(next)
		if err != nil {
			t.Fatal(err)
		}
		if !sm2.Verify(&priv.PublicKey, digest, r, s) {
			t.Fatal("gmsm rejects a signature over the digest")
		}
	}
}

func TestSignDigestRejectsBadKeyAndDigest(t *testing.T) {
	broken := &sm2.PrivateKey{PublicKey: sm2.PublicKey{Curve: sm2.P256Sm2()}}
	if _, err := signDigest(broken, make([]byte, 32), rand.Reader); err == nil {
		t.Fatal("signed with a key that has no private scalar")
	}
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signDigest(priv, make([]byte, sm3DigestSize), bytes.NewReader(nil)); err == nil {
		t.Fatal("signed with an exhausted random source")
	}
}
