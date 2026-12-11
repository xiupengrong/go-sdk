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

package conn

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tjfoc/gmsm/sm2"
	smx509 "github.com/tjfoc/gmsm/x509"
)

// gmTestCertificates 生成一套国密 SDK 证书（PEM）：自签 CA、CA 签发的签名证书与
// 加密证书、签名证书的私钥（PKCS#8）。
func gmTestCertificates(t *testing.T) (ca, sign, signKey, enc []byte) {
	t.Helper()
	issue := func(cn string, parent *smx509.Certificate, parentKey *sm2.PrivateKey, usage smx509.KeyUsage) (*smx509.Certificate, *sm2.PrivateKey, []byte) {
		key, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &smx509.Certificate{
			SerialNumber:       big.NewInt(1),
			Subject:            pkix.Name{CommonName: cn},
			NotBefore:          time.Now().Add(-time.Hour),
			NotAfter:           time.Now().Add(time.Hour),
			KeyUsage:           usage,
			SignatureAlgorithm: smx509.SM2WithSM3,
		}
		if parent == nil {
			template.IsCA = true
			template.BasicConstraintsValid = true
			parent, parentKey = template, key
		}
		der, err := smx509.CreateCertificate(template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		return template, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	caTemplate, caKey, caPEM := issue("test-ca", nil, nil, smx509.KeyUsageCertSign)
	_, signKey2, signPEM := issue("sdk", caTemplate, caKey, smx509.KeyUsageDigitalSignature)
	_, _, encPEM := issue("ensdk", caTemplate, caKey, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment|smx509.KeyUsageKeyAgreement)
	keyDER, err := smx509.MarshalSm2UnecryptedPrivateKey(signKey2)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, signPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), encPEM
}

// 国密入口收到坏 CA、坏证书或配不上的私钥时返回错误，不能像上游 DialContextChannel
// 那样对坏 CA 直接 panic。
func TestDialContextGMChannelRejectsBadInput(t *testing.T) {
	ca, sign, signKey, enc := gmTestCertificates(t)
	_, otherSign, _, _ := gmTestCertificates(t)
	bad := []byte("not a certificate")
	for name, in := range map[string]struct{ ca, cert, key, enc []byte }{
		"bad CA":              {bad, sign, signKey, enc},
		"bad certificate":     {ca, bad, signKey, enc},
		"bad key":             {ca, sign, bad, enc},
		"bad encryption cert": {ca, sign, signKey, bad},
		"key of another cert": {ca, otherSign, signKey, enc},
	} {
		conn, err := DialContextGMChannel("127.0.0.1:1", in.ca, in.cert, in.key, in.enc, 1)
		if err == nil {
			conn.Close()
			t.Errorf("%s: dial succeeded", name)
			continue
		}
		if strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: reached dialing with bad certificates: %v", name, err)
		}
	}
}

// 国密入口确实用国密握手连接节点：对端收到的第一条记录是只提供 ECC_SM4_CBC_SM3 的 ClientHello。
func TestDialContextGMChannelStartsGMTLSHandshake(t *testing.T) {
	ca, sign, signKey, enc := gmTestCertificates(t)
	hellos := make(chan []byte, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			hellos <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 50) // 记录头 5 字节 + ClientHello 45 字节
		io.ReadFull(c, buf)
		hellos <- buf
	}()
	conn, err := DialContextGMChannel(ln.Addr().String(), ca, sign, signKey, enc, 1)
	if err == nil {
		conn.Close()
		t.Fatal("dial succeeded against a listener that speaks no TLS")
	}
	hello := <-hellos
	wantHead := []byte{0x16, 0x03, 0x03, 0x00, 0x2d, 0x01, 0x00, 0x00, 0x29, 0x03, 0x03}
	wantTail := []byte{0x00, 0x02, 0xe0, 0x13, 0x01, 0x00} // 套件数 2、ECC_SM4_CBC_SM3、压缩方法 null
	switch {
	case len(hello) != 50:
		t.Errorf("ClientHello record has %d bytes, want 50", len(hello))
	case !bytes.Equal(hello[:len(wantHead)], wantHead):
		t.Errorf("record starts with % x, want % x", hello[:len(wantHead)], wantHead)
	case !bytes.Equal(hello[len(hello)-len(wantTail):], wantTail):
		t.Errorf("ClientHello ends with % x, want % x", hello[len(hello)-len(wantTail):], wantTail)
	}
}
