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
	"crypto/ecdsa"
	"errors"
	"fmt"

	"github.com/tjfoc/gmsm/sm2"
	smx509 "github.com/tjfoc/gmsm/x509"
)

// 握手消息类型。
const (
	typeHelloRequest       byte = 0
	typeClientHello        byte = 1
	typeServerHello        byte = 2
	typeNewSessionTicket   byte = 4
	typeCertificate        byte = 11
	typeServerKeyExchange  byte = 12
	typeCertificateRequest byte = 13
	typeServerHelloDone    byte = 14
	typeCertificateVerify  byte = 15
	typeClientKeyExchange  byte = 16
	typeFinished           byte = 20
)

const (
	// handshakeVersion 是握手与记录层使用的版本号：TLS 1.2。节点只接受它，
	// 国密文档里的 0x0101 会被拒绝（protocol_version 警报）。
	handshakeVersion uint16 = 0x0303
	// cipherSuiteECCSM4CBCSM3 是 ECC_SM4_CBC_SM3：SM2 双证书、SM4-CBC、HMAC-SM3。
	cipherSuiteECCSM4CBCSM3 uint16 = 0xe013
	// 节点在签名算法里使用的编号：SM3 摘要、ECDSA 签名（TASSL 的 TLSEXT_hash_sm3）。
	sigAlgHashSM3        byte = 0x07
	sigAlgSignatureECDSA byte = 0x03

	randomLength       = 32
	preMasterSecretLen = 48
	finishedLength     = 12
	masterSecretLen    = 48
	keyBlockLen        = 2*sm3DigestSize + 2*sm4BlockSize + 2*sm4BlockSize

	seedMasterSecret   = "master secret"
	seedKeyExpansion   = "key expansion"
	seedClientFinished = "client finished"
	seedServerFinished = "server finished"

	encryptionKeyUsage = smx509.KeyUsageKeyEncipherment | smx509.KeyUsageDataEncipherment | smx509.KeyUsageKeyAgreement
)

var errMalformedHandshake = errors.New("malformed handshake message")

// appendUint16 与 appendUint24 按网络序追加无符号整数。
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendUint24(b []byte, v int) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

func uint16_(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

func uint24(b []byte) int { return int(b[0])<<16 | int(b[1])<<8 | int(b[2]) }

// handshakeHeader 为握手消息加上 4 字节头。
func handshakeHeader(typ byte, body []byte) []byte {
	msg := make([]byte, 4+len(body))
	msg[0] = typ
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

// clientHelloMsg 是本实现发出的 ClientHello：TLS 1.2、空会话 ID、
// 只提供 ECC_SM4_CBC_SM3、不带扩展。
type clientHelloMsg struct {
	random []byte
}

func (m clientHelloMsg) marshal() []byte {
	body := make([]byte, 0, 2+randomLength+1+2+2+1+1)
	body = appendUint16(body, handshakeVersion)
	body = append(body, m.random...)
	body = append(body, 0) // session id
	body = appendUint16(body, 2)
	body = appendUint16(body, cipherSuiteECCSM4CBCSM3)
	body = append(body, 1, 0) // compression methods: null
	return handshakeHeader(typeClientHello, body)
}

// serverHelloMsg 是节点在 ServerHello 里给出的信息。
type serverHelloMsg struct {
	random      []byte
	cipherSuite uint16
}

// parseServerHello 解析 ServerHello。只接受 TLS 1.2 与 ECC_SM4_CBC_SM3，
// 带扩展的 ServerHello 也不接受：本实现没有向节点提供任何扩展。
func parseServerHello(body []byte) (*serverHelloMsg, error) {
	// version(2) + random(32) + session id length(1) + suite(2) + compression(1)
	if len(body) < 38 || int(body[34]) > 32 || len(body) != 38+int(body[34]) {
		return nil, fmt.Errorf("%w: ServerHello length %d", errMalformedHandshake, len(body))
	}
	if uint16_(body) != handshakeVersion {
		return nil, fmt.Errorf("%w: ServerHello version %#04x", errMalformedHandshake, uint16_(body))
	}
	p := 35 + int(body[34])
	suite := uint16_(body[p:])
	if body[p+2] != 0 {
		return nil, fmt.Errorf("%w: ServerHello compression method %d", errMalformedHandshake, body[p+2])
	}
	return &serverHelloMsg{random: append([]byte{}, body[2:34]...), cipherSuite: suite}, nil
}

// parseCertificates 解析 Certificate 消息，返回节点给出的整串证书。
// 国密套件下顺序是：签名证书、签名证书的 CA 证书、加密证书。
func parseCertificates(body []byte) ([]*smx509.Certificate, error) {
	if len(body) < 3 || uint24(body) != len(body)-3 {
		return nil, fmt.Errorf("%w: Certificate length %d declares %d", errMalformedHandshake, len(body)-3, uint24(body))
	}
	var certs []*smx509.Certificate
	for p := 3; p < len(body); {
		if len(body)-p < 3 || uint24(body[p:]) > len(body)-p-3 {
			return nil, fmt.Errorf("%w: Certificate entry overruns the message", errMalformedHandshake)
		}
		der := body[p+3 : p+3+uint24(body[p:])]
		cert, err := smx509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errMalformedHandshake, err)
		}
		certs = append(certs, cert)
		p += 3 + len(der)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: empty Certificate message", errMalformedHandshake)
	}
	return certs, nil
}

// parseServerKeyExchange 解析 ECC 套件的 ServerKeyExchange，返回节点对
// serverKeyExchangeData 的 DER 签名。消息里没有 DH/ECDH 参数：
// 07 03 | 签名长度(2) | 签名。
func parseServerKeyExchange(body []byte) ([]byte, error) {
	if len(body) < 4 || body[0] != sigAlgHashSM3 || body[1] != sigAlgSignatureECDSA {
		return nil, fmt.Errorf("%w: ServerKeyExchange signature algorithm %X", errMalformedHandshake, body)
	}
	if int(uint16_(body[2:])) != len(body)-4 {
		return nil, fmt.Errorf("%w: ServerKeyExchange signature length %d, message %d", errMalformedHandshake, uint16_(body[2:]), len(body)-4)
	}
	return append([]byte{}, body[4:]...), nil
}

// serverKeyExchangeData 是节点在 ServerKeyExchange 里签名的数据。
func serverKeyExchangeData(clientRandom, serverRandom, encCertificateDER []byte) []byte {
	data := make([]byte, 0, 2*randomLength+3+len(encCertificateDER))
	data = append(data, clientRandom...)
	data = append(data, serverRandom...)
	data = appendUint24(data, len(encCertificateDER))
	return append(data, encCertificateDER...)
}

// sm2PublicKey 取出证书里的 SM2 公钥。
func sm2PublicKey(cert *smx509.Certificate) *sm2.PublicKey {
	pub, _ := cert.PublicKey.(*ecdsa.PublicKey)
	if pub == nil || pub.Curve == nil || pub.Curve != sm2.P256Sm2() {
		return nil
	}
	return &sm2.PublicKey{Curve: pub.Curve, X: pub.X, Y: pub.Y}
}

// verifySignatureWithZA 按 GB/T 32918 验证 msg 的 DER 签名：先算 ZA 与 SM3 摘要，再验签。
func verifySignatureWithZA(pub *sm2.PublicKey, msg, sig []byte) bool {
	return pub != nil && pub.Verify(msg, sig)
}

// isEncryptionCertificate 按密钥用途区分加密证书与签名证书，规则与节点的 ssl_cert_type 一致。
func isEncryptionCertificate(cert *smx509.Certificate) bool {
	return cert.KeyUsage&encryptionKeyUsage != 0
}
