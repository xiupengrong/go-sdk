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
	"encoding/binary"
	"os"
	"testing"

	smx509 "github.com/tjfoc/gmsm/x509"
)

// 夹具取自 FISCO BCOS 2.11.1 国密 channel 节点（TASSL）对一次真实握手的响应：
// testdata/node_client_hello.bin 是 SDK 一侧发出的 ClientHello 记录，
// testdata/node_flight1.bin 是节点回给它的第一段握手记录（ServerHello 到 ServerHelloDone），
// testdata/node_ca.crt 是给这些证书签发的 CA。夹具里只有公开信息，没有任何私钥。
const (
	nodeClientRandom = "7065b75baffe82673c828ef7811d0ccdc96244d4bfb1a182772b637db704bb06"
	nodeServerRandom = "7c229dc1a11a14c55be90bf74c27cc1be966c09822ae497f050921f81971d55c"
)

type handshakeMessage struct {
	typ  byte
	body []byte
}

// nodeFlight 读出夹具里的全部握手消息（记录头 5 字节，消息头 4 字节）。
func nodeFlight(t *testing.T) []handshakeMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/node_flight1.bin")
	if err != nil {
		t.Fatal(err)
	}
	var msgs []handshakeMessage
	for len(raw) > 0 {
		if len(raw) < recordHeaderLen {
			t.Fatalf("truncated record header, %d bytes left", len(raw))
		}
		n := int(binary.BigEndian.Uint16(raw[3:5]))
		if raw[0] != recordTypeHandshake || len(raw) < recordHeaderLen+n {
			t.Fatalf("unexpected record: type %d, length %d, %d bytes available", raw[0], n, len(raw)-recordHeaderLen)
		}
		body := raw[recordHeaderLen : recordHeaderLen+n]
		raw = raw[recordHeaderLen+n:]
		for len(body) > 0 {
			l := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
			msgs = append(msgs, handshakeMessage{body[0], append([]byte{}, body[4:4+l]...)})
			body = body[4+l:]
		}
	}
	return msgs
}

// nodeMessage 返回节点第一段握手里指定类型的消息。
func nodeMessage(t *testing.T, typ byte) []byte {
	t.Helper()
	for _, m := range nodeFlight(t) {
		if m.typ == typ {
			return m.body
		}
	}
	t.Fatalf("no handshake message of type %d in the fixture", typ)
	return nil
}

func nodeCAPool(t *testing.T) *smx509.CertPool {
	t.Helper()
	pem, err := os.ReadFile("testdata/node_ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	pool := smx509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("node_ca.crt does not contain a certificate")
	}
	return pool
}

func TestNodeFlightShape(t *testing.T) {
	var got []byte
	for _, m := range nodeFlight(t) {
		got = append(got, m.typ)
	}
	want := []byte{typeServerHello, typeCertificate, typeServerKeyExchange, typeCertificateRequest, typeServerHelloDone}
	if !bytes.Equal(got, want) {
		t.Fatalf("message types = %v, want %v", got, want)
	}
}

func TestClientHelloMarshal(t *testing.T) {
	random := unhex(nodeClientRandom)
	got := clientHelloMsg{random: random}.marshal()
	want := append([]byte{0x01, 0x00, 0x00, 0x29, 0x03, 0x03}, random...)
	want = append(want, 0x00, 0x00, 0x02, 0xe0, 0x13, 0x01, 0x00)
	if !bytes.Equal(got, want) {
		t.Errorf("ClientHello got  %X", got)
		t.Fatalf("ClientHello want %X", want)
	}
	if len(got) != 45 {
		t.Fatalf("ClientHello length = %d, want 45", len(got))
	}
}

func TestParseServerHello(t *testing.T) {
	hello, err := parseServerHello(nodeMessage(t, typeServerHello))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hello.random, unhex(nodeServerRandom)) {
		t.Fatalf("server random = %X", hello.random)
	}
	if hello.cipherSuite != cipherSuiteECCSM4CBCSM3 {
		t.Fatalf("cipher suite = %#04x", hello.cipherSuite)
	}

	original := nodeMessage(t, typeServerHello)
	for _, c := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"SM2 key agreement suite", func(b []byte) { b[len(b)-2] = 0xe0; b[len(b)-1] = 0x11 }},
		{"TLS 1.1", func(b []byte) { b[1] = 0x02 }},
		{"compressed", func(b []byte) { b[len(b)-1] = 0x01 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := append([]byte{}, original...)
			c.mutate(b)
			if _, err := parseServerHello(b); err == nil {
				t.Fatal("ServerHello accepted")
			}
		})
	}
	for _, n := range []int{0, 1, 33, 34, 37, len(original) - 1} {
		if _, err := parseServerHello(original[:n]); err == nil {
			t.Fatalf("truncated ServerHello of %d bytes accepted", n)
		}
	}
	withExtension := append(append([]byte{}, original...), 0x00, 0x02, 0x00, 0x00)
	if _, err := parseServerHello(withExtension); err == nil {
		t.Fatal("ServerHello with extensions accepted")
	}
}

func TestParseCertificates(t *testing.T) {
	certs, err := parseCertificates(nodeMessage(t, typeCertificate))
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 3 {
		t.Fatalf("got %d certificates, want 3", len(certs))
	}
	if certs[0].Subject.CommonName != "node0" || certs[0].Subject.OrganizationalUnit[0] != "node" {
		t.Fatalf("first certificate is %v, want the signing certificate", certs[0].Subject)
	}
	if !certs[1].IsCA {
		t.Fatal("second certificate is not the CA")
	}
	if certs[2].Subject.OrganizationalUnit[0] != "ennode" {
		t.Fatalf("last certificate is %v, want the encryption certificate", certs[2].Subject)
	}
	if isEncryptionCertificate(certs[0]) || !isEncryptionCertificate(certs[2]) {
		t.Fatal("key usage does not tell the signing and the encryption certificate apart")
	}

	original := nodeMessage(t, typeCertificate)
	for _, c := range []struct {
		name string
		body []byte
	}{
		{"empty", []byte{0, 0, 0}},
		{"empty with trailing byte", []byte{0, 0, 0, 0}},
		{"length beyond message", []byte{0, 0, 5, 0, 0, 3, 1, 2}},
		{"declared total too small", append([]byte{0, 0, 3}, original[3:]...)},
		{"declared total too large", append([]byte{0, 7, 0x16}, original[3:]...)},
		{"not a certificate", []byte{0, 0, 7, 0, 0, 4, 1, 2, 3, 4}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parseCertificates(c.body); err == nil {
				t.Fatal("Certificate message accepted")
			}
		})
	}
}

func TestParseServerKeyExchange(t *testing.T) {
	sig, err := parseServerKeyExchange(nodeMessage(t, typeServerKeyExchange))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 70 {
		t.Fatalf("signature length = %d, want 70", len(sig))
	}
	if sig[0] != 0x30 {
		t.Fatalf("signature is not DER: %X", sig[:4])
	}

	original := nodeMessage(t, typeServerKeyExchange)
	for _, c := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"IANA SM3 identifier", func(b []byte) []byte { b[0] = 0x08; return b }},
		{"RSA signature identifier", func(b []byte) []byte { b[1] = 0x01; return b }},
		{"signature shorter than declared", func(b []byte) []byte { return b[:len(b)-1] }},
		{"signature longer than declared", func(b []byte) []byte { return append(b, 0) }},
		{"empty", func([]byte) []byte { return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := append([]byte{}, original...)
			if _, err := parseServerKeyExchange(c.mutate(b)); err == nil {
				t.Fatal("ServerKeyExchange accepted")
			}
		})
	}
}

// 节点对 ServerKeyExchange 的签名按 GB/T 32918 带 ZA 计算，签名输入是
// client_random ‖ server_random ‖ 长度(3) ‖ 加密证书 DER。
func TestVerifyServerKeyExchangeSignedByNode(t *testing.T) {
	certs, err := parseCertificates(nodeMessage(t, typeCertificate))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := parseServerKeyExchange(nodeMessage(t, typeServerKeyExchange))
	if err != nil {
		t.Fatal(err)
	}
	encCert := certs[len(certs)-1]
	signed := serverKeyExchangeData(unhex(nodeClientRandom), unhex(nodeServerRandom), encCert.Raw)
	wantLen := 32 + 32 + 3 + len(encCert.Raw)
	if len(signed) != wantLen {
		t.Fatalf("signed data length = %d, want %d", len(signed), wantLen)
	}
	prefix := []byte{0x00, byte(len(encCert.Raw) >> 8), byte(len(encCert.Raw))}
	if !bytes.Equal(signed[64:67], prefix) {
		t.Fatalf("certificate length prefix = %X, want %X", signed[64:67], prefix)
	}
	if !bytes.Equal(signed[67:], encCert.Raw) {
		t.Fatal("signed data does not end with the encryption certificate")
	}
	if !verifySignatureWithZA(sm2PublicKey(certs[0]), signed, sig) {
		t.Fatal("the signature the node produced does not verify")
	}

	other := append([]byte{}, signed...)
	other[0] ^= 0x01
	if verifySignatureWithZA(sm2PublicKey(certs[0]), other, sig) {
		t.Fatal("the node signature verifies against different data")
	}
	badSig := append([]byte{}, sig...)
	badSig[len(badSig)-1] ^= 0x01
	if verifySignatureWithZA(sm2PublicKey(certs[0]), signed, badSig) {
		t.Fatal("a modified signature verifies")
	}
}

func TestVerifyCertificatesIssuedByNodeCA(t *testing.T) {
	certs, err := parseCertificates(nodeMessage(t, typeCertificate))
	if err != nil {
		t.Fatal(err)
	}
	opts := smx509.VerifyOptions{Roots: nodeCAPool(t), Intermediates: smx509.NewCertPool(), KeyUsages: []smx509.ExtKeyUsage{smx509.ExtKeyUsageAny}}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		t.Fatalf("the node signing certificate does not verify: %v", err)
	}
	if _, err := certs[len(certs)-1].Verify(opts); err != nil {
		t.Fatalf("the node encryption certificate does not verify: %v", err)
	}
	opts.Roots = smx509.NewCertPool()
	if _, err := certs[0].Verify(opts); err == nil {
		t.Fatal("the node certificate verifies against an empty trust store")
	}
	opts.Roots = nodeCAPool(t)
	opts.CurrentTime = certs[0].NotAfter.Add(1)
	if _, err := certs[0].Verify(opts); err == nil {
		t.Fatal("an expired node certificate verifies")
	}
}
