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
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/tjfoc/gmsm/sm2"
	"github.com/tjfoc/gmsm/sm3"
	smx509 "github.com/tjfoc/gmsm/x509"
)

var testSerialNumber int64

// testCA 签发测试用的 SM2 证书。
type testCA struct {
	t    *testing.T
	cert *smx509.Certificate
	key  *sm2.PrivateKey
}

// testIdentity 是一台参与方的一对证书：签名证书与加密证书各用一个密钥对。
type testIdentity struct {
	sign, enc       *smx509.Certificate
	signKey, encKey *sm2.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &testCA{t: t, key: key}
	ca.cert = ca.sign("test-ca", "chain", &smx509.Certificate{
		IsCA:                  true,
		KeyUsage:              smx509.KeyUsageCertSign | smx509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}, &key.PublicKey, key)
	return ca
}

// sign 用 CA 签一张证书并重新解析；extra 是模板上附加的字段。
func (ca *testCA) sign(cn, ou string, extra *smx509.Certificate, pub *sm2.PublicKey, signer *sm2.PrivateKey) *smx509.Certificate {
	ca.t.Helper()
	testSerialNumber++
	template := &smx509.Certificate{
		SerialNumber:          big.NewInt(testSerialNumber),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"gmtls-test"}, OrganizationalUnit: []string{ou}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: extra.BasicConstraintsValid,
		IsCA:                  extra.IsCA,
		KeyUsage:              extra.KeyUsage,
		SignatureAlgorithm:    smx509.SM2WithSM3,
	}
	parent := ca.cert
	if parent == nil {
		parent = template
	}
	der, err := smx509.CreateCertificate(template, parent, pub, signer)
	if err != nil {
		ca.t.Fatal(err)
	}
	cert, err := smx509.ReadCertificateFromPem(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		ca.t.Fatal(err)
	}
	return cert
}

// issue 给 cn 签发签名证书（OU 为 ou）与加密证书（OU 为 en+ou）。
func (ca *testCA) issue(cn, ou string) *testIdentity {
	ca.t.Helper()
	signKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	encKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	return &testIdentity{
		sign:    ca.sign(cn, ou, &smx509.Certificate{KeyUsage: smx509.KeyUsageDigitalSignature}, &signKey.PublicKey, ca.key),
		signKey: signKey,
		enc:     ca.sign(cn, "en"+ou, &smx509.Certificate{KeyUsage: encryptionKeyUsage}, &encKey.PublicKey, ca.key),
		encKey:  encKey,
	}
}

func (ca *testCA) pool() *smx509.CertPool {
	pool := smx509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// certificatePEM 返回证书的 PEM 编码。
func certificatePEM(cert *smx509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// privateKeyPEM 返回私钥的 PKCS#8 PEM 编码。
func privateKeyPEM(key *sm2.PrivateKey) []byte {
	der, err := smx509.MarshalSm2UnecryptedPrivateKey(key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// load 把一对证书与签名私钥装进客户端配置使用的 Certificate。
func (id *testIdentity) load(t *testing.T) Certificate {
	t.Helper()
	cert, err := LoadCertificate(certificatePEM(id.sign), privateKeyPEM(id.signKey), certificatePEM(id.enc))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// readTestRecord 从连接上读出一条记录。
func readTestRecord(conn net.Conn) (byte, []byte, error) {
	head := make([]byte, recordHeaderLen)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(head[3:5]))
	_, err := io.ReadFull(conn, payload)
	return head[0], payload, err
}

// writeTestRecord 往连接上写一条记录。
func writeTestRecord(conn net.Conn, typ byte, payload []byte) error {
	head := []byte{typ, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
	_, err := conn.Write(append(head, payload...))
	return err
}

// nodeSeen 是节点一侧在一次握手里看到的客户端行为。
type nodeSeen struct {
	clientRandom []byte
	ciphers      []uint16
	certificates [][]byte // 客户端 Certificate 消息里的证书，按发出顺序
	preMaster    []byte   // 从 ClientKeyExchange 里解出的预主密钥
	verifyOK     bool     // 客户端的 CertificateVerify 是否验签通过
}

// fakeNode 按国密 channel 节点（TASSL）的流程完成握手：
// ServerHello 单独一条记录，Certificate、ServerKeyExchange、CertificateRequest、
// ServerHelloDone 合在一条记录里，与节点实际发送的一致（见 testdata）。
type fakeNode struct {
	t   *testing.T
	tCA *testCA
	id  *testIdentity
	// 握手后两个方向的记录层状态。
	in, out   *cipherState
	sentEmpty bool

	// 故障注入
	tamperSKE   bool // 发出验不过的 ServerKeyExchange 签名
	alert       byte // 非 0 时读完客户端的 CertificateVerify 后回这个 fatal 警报
	badFinished bool // 发出错误的 Finished
	// onlySignCertificate 为 true 时 Certificate 消息里只放签名证书。
	onlySignCertificate bool
}

func (n *fakeNode) fail(format string, a ...interface{}) (*nodeSeen, error) {
	return nil, fmt.Errorf("node: "+format, a...)
}

// randomBytes 返回 n 个密码学随机字节。
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// serve 在连接上完成握手，返回看到的客户端行为。
func (n *fakeNode) serve(conn net.Conn) (*nodeSeen, error) {
	seen := &nodeSeen{}
	var hs []byte
	typ, payload, err := readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeHandshake || len(payload) != 45 || payload[0] != typeClientHello {
		return n.fail("ClientHello record: type %d, length %d", typ, len(payload))
	}
	if payload[4] != 3 || payload[5] != 3 || binary.BigEndian.Uint16(payload[39:41]) != 2 || payload[38] != 0 {
		return n.fail("ClientHello version, session id or cipher suite list: %X", payload[4:41])
	}
	suite := binary.BigEndian.Uint16(payload[41:43])
	if suite != cipherSuiteECCSM4CBCSM3 {
		return n.fail("cipher suite %#04x", suite)
	}
	seen.clientRandom = append([]byte{}, payload[6:38]...)
	seen.ciphers = []uint16{suite}
	hs = append(hs, payload...)

	serverRandom := randomBytes(n.t, randomLength)
	hello := []byte{3, 3}
	hello = append(hello, serverRandom...)
	hello = append(hello, 32)
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0xe0, 0x13, 0)
	certs := []byte{}
	chain := []*smx509.Certificate{n.id.sign, n.tCA.cert, n.id.enc}
	if n.onlySignCertificate {
		chain = chain[:1]
	}
	for _, c := range chain {
		certs = appendUint24(certs, len(c.Raw))
		certs = append(certs, c.Raw...)
	}
	sig, err := n.id.signKey.Sign(rand.Reader, serverKeyExchangeData(seen.clientRandom, serverRandom, n.id.enc.Raw), nil)
	if err != nil {
		return nil, err
	}
	if n.tamperSKE {
		sig[len(sig)-1] ^= 0x01
	}
	ske := []byte{sigAlgHashSM3, sigAlgSignatureECDSA, byte(len(sig) >> 8), byte(len(sig))}
	ske = append(ske, sig...)
	// certificate_types、签名算法列表（与节点一致）、空的 CA 名单
	request := []byte{3, 1, 2, 0x40, 0, 2, 0x07, 0x03, 0, 0}
	rest := handshakeHeader(typeCertificate, append(appendUint24(nil, len(certs)), certs...))
	rest = append(rest, handshakeHeader(typeServerKeyExchange, ske)...)
	rest = append(rest, handshakeHeader(typeCertificateRequest, request)...)
	rest = append(rest, handshakeHeader(typeServerHelloDone, nil)...)
	serverHello := handshakeHeader(typeServerHello, hello)
	if err := writeTestRecord(conn, recordTypeHandshake, serverHello); err != nil {
		return nil, err
	}
	if err := writeTestRecord(conn, recordTypeHandshake, rest); err != nil {
		return nil, err
	}
	hs = append(hs, serverHello...)
	hs = append(hs, rest...)

	// 客户端 Certificate：签名证书、证书链、加密证书
	typ, payload, err = readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeHandshake || len(payload) < 4 || payload[0] != typeCertificate {
		return n.fail("expected Certificate, got record type %d", typ)
	}
	hs = append(hs, payload...)
	for p := 7; p+3 <= len(payload); {
		l := int(payload[p])<<16 | int(payload[p+1])<<8 | int(payload[p+2])
		if l > len(payload)-p-3 {
			return n.fail("Certificate entry overruns the message")
		}
		seen.certificates = append(seen.certificates, append([]byte{}, payload[p+3:p+3+l]...))
		p += 3 + l
	}
	if len(seen.certificates) == 0 {
		return n.fail("empty client Certificate")
	}

	// ClientKeyExchange：用节点的加密私钥解出预主密钥
	typ, payload, err = readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeHandshake || len(payload) < 6 || payload[0] != typeClientKeyExchange {
		return n.fail("expected ClientKeyExchange, got record type %d", typ)
	}
	hs = append(hs, payload...)
	if int(binary.BigEndian.Uint16(payload[4:6])) != len(payload)-6 {
		return n.fail("ClientKeyExchange length %d, message %d", binary.BigEndian.Uint16(payload[4:6]), len(payload)-6)
	}
	if seen.preMaster, err = n.id.encKey.DecryptAsn1(payload[6:]); err != nil {
		return n.fail("ClientKeyExchange does not decrypt with the node encryption key: %v", err)
	}
	if len(seen.preMaster) != preMasterSecretLen || seen.preMaster[0] != 3 || seen.preMaster[1] != 3 {
		return n.fail("pre-master secret = %X", seen.preMaster)
	}

	// CertificateVerify：对从 ClientHello 到客户端 Certificate 的握手消息的 SM3 摘要签名，不带 ZA
	typ, payload, err = readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeHandshake || len(payload) < 8 || payload[0] != typeCertificateVerify || payload[4] != sigAlgHashSM3 || payload[5] != sigAlgSignatureECDSA {
		return n.fail("expected CertificateVerify, got record type %d message type %d", typ, payload[0])
	}
	sigLen := int(binary.BigEndian.Uint16(payload[6:8]))
	if sigLen != len(payload)-8 {
		return n.fail("CertificateVerify signature length %d, message %d", sigLen, len(payload)-8)
	}
	var r, s *big.Int
	if clientSign, err := smx509.ParseCertificate(seen.certificates[0]); err == nil {
		if r, s, err = sm2.SignDataToSignDigit(payload[8:]); err == nil {
			pub := clientSign.PublicKey.(*ecdsa.PublicKey)
			seen.verifyOK = sm2.Verify(&sm2.PublicKey{Curve: pub.Curve, X: pub.X, Y: pub.Y}, sm3.Sm3Sum(hs), r, s)
		}
	}
	hs = append(hs, payload...)

	if n.alert != 0 {
		// 节点发完警报后只是把客户端后续的数据读掉。net.Pipe 的写要等对端读走才返回，
		// 同步写会和正在发 ChangeCipherSpec 的客户端互相等待（TCP 有发送缓冲，不会），所以放到独立 goroutine。
		go writeTestRecord(conn, recordTypeAlert, []byte{2, n.alert})
		return seen, nil
	}

	master := prf(seen.preMaster, append([]byte(seedMasterSecret), append(append([]byte{}, seen.clientRandom...), serverRandom...)...), masterSecretLen)
	keyBlock := prf(master, append([]byte(seedKeyExpansion), append(append([]byte{}, serverRandom...), seen.clientRandom...)...), keyBlockLen)
	// RFC 5246 §6.3 的 key_block 顺序：client MAC(32) ‖ server MAC(32) ‖ client key(16)
	// ‖ server key(16) ‖ client IV(16) ‖ server IV(16)。这里故意按 RFC 的字节偏移直接切，
	// 不与实现共用切分代码，实现切错下标时才能拦住。
	if n.in, err = newCipherState(keyBlock[0:32], keyBlock[64:80]); err != nil {
		return nil, err
	}
	if n.out, err = newCipherState(keyBlock[32:64], keyBlock[80:96]); err != nil {
		return nil, err
	}

	typ, payload, err = readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeChangeCipherSpec || !bytes.Equal(payload, []byte{1}) {
		return n.fail("expected ChangeCipherSpec, got record type %d payload %X", typ, payload)
	}
	typ, payload, err = readTestRecord(conn)
	if err != nil {
		return nil, err
	}
	if typ != recordTypeHandshake {
		return n.fail("expected the client Finished, got record type %d", typ)
	}
	finished, err := n.in.decrypt(recordTypeHandshake, payload)
	if err != nil {
		return n.fail("client Finished does not decrypt: %v", err)
	}
	verify := prf(master, append([]byte(seedClientFinished), sm3.Sm3Sum(hs)...), finishedLength)
	if !bytes.Equal(finished, handshakeHeader(typeFinished, verify)) {
		return n.fail("client Finished mismatch: got %X, want %X", finished, verify)
	}
	hs = append(hs, finished...)

	if err := writeTestRecord(conn, recordTypeChangeCipherSpec, []byte{1}); err != nil {
		return nil, err
	}
	verify = prf(master, append([]byte(seedServerFinished), sm3.Sm3Sum(hs)...), finishedLength)
	if n.badFinished {
		verify[0] ^= 0xff
	}
	payload = n.out.encrypt(randomBytes(n.t, sm4BlockSize), recordTypeHandshake, handshakeHeader(typeFinished, verify))
	return seen, writeTestRecord(conn, recordTypeHandshake, payload)
}

// send 把应用数据按记录上限分片后发给客户端；第一条之前像节点一样先发一个空分片。
func (n *fakeNode) send(conn net.Conn, data []byte) error {
	if !n.sentEmpty {
		n.sentEmpty = true
		payload := n.out.encrypt(randomBytes(n.t, sm4BlockSize), recordTypeApplicationData, nil)
		if err := writeTestRecord(conn, recordTypeApplicationData, payload); err != nil {
			return err
		}
	}
	for len(data) > 0 {
		length := len(data)
		if length > maxPlaintext {
			length = maxPlaintext
		}
		payload := n.out.encrypt(randomBytes(n.t, sm4BlockSize), recordTypeApplicationData, data[:length])
		if err := writeTestRecord(conn, recordTypeApplicationData, payload); err != nil {
			return err
		}
		data = data[length:]
	}
	return nil
}

// recv 读出下一条非空的应用数据。
func (n *fakeNode) recv(conn net.Conn) ([]byte, error) {
	for {
		typ, payload, err := readTestRecord(conn)
		if err != nil {
			return nil, err
		}
		if typ != recordTypeApplicationData {
			return nil, fmt.Errorf("node: record type %d", typ)
		}
		plain, err := n.in.decrypt(typ, payload)
		if err != nil {
			return nil, fmt.Errorf("node: %v", err)
		}
		if len(plain) > 0 {
			return plain, nil
		}
	}
}
