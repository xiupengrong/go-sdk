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
	"fmt"
	"io"

	smx509 "github.com/tjfoc/gmsm/x509"
)

const alertUnsupportedCertificate byte = 43

// runHandshake 完成一次握手。失败时关闭连接：节点拒绝一次握手后不会在原连接上重试。
func (c *Conn) runHandshake() error {
	if err := c.config.validate(); err != nil {
		return err
	}
	if err := c.handshake(); err != nil {
		c.conn.Close()
		return err
	}
	return nil
}

// handshake 按 ECC_SM4_CBC_SM3 与节点握手：
//
//	Client                                          Server
//	ClientHello →                ServerHello, Certificate, ServerKeyExchange,
//	                              CertificateRequest, ServerHelloDone
//	Certificate, ClientKeyExchange, CertificateVerify,
//	ChangeCipherSpec, Finished → ChangeCipherSpec, Finished
func (c *Conn) handshake() error {
	c.cipherSuite = cipherSuiteECCSM4CBCSM3
	c.clientRandom = make([]byte, randomLength)
	if _, err := io.ReadFull(c.rand, c.clientRandom); err != nil {
		return err
	}
	if err := c.writeHandshake(clientHelloMsg{random: c.clientRandom}.marshal()); err != nil {
		return err
	}

	helloSeen, certsSeen, skeSeen := false, false, false
read:
	for {
		typ, body, err := c.readHandshakeMessage()
		if err != nil {
			return err
		}
		switch typ {
		case typeServerHello:
			if helloSeen {
				return c.abort(alertUnexpectedMessage, "duplicate ServerHello")
			}
			hello, err := parseServerHello(body)
			if err != nil {
				return c.abort(alertDecodeError, "%v", err)
			}
			if hello.cipherSuite != cipherSuiteECCSM4CBCSM3 {
				return c.abort(alertIllegalParameter, "node selected cipher suite %#04x, want %#04x", hello.cipherSuite, cipherSuiteECCSM4CBCSM3)
			}
			helloSeen, c.serverRandom = true, hello.random
		case typeCertificate:
			if !helloSeen || certsSeen {
				return c.abort(alertUnexpectedMessage, "unexpected Certificate")
			}
			if err := c.setNodeCertificates(body); err != nil {
				return err
			}
			certsSeen = true
		case typeServerKeyExchange:
			if !certsSeen || skeSeen {
				return c.abort(alertUnexpectedMessage, "unexpected ServerKeyExchange")
			}
			if err := c.verifyServerKeyExchange(body); err != nil {
				return err
			}
			skeSeen = true
		case typeCertificateRequest:
			// 节点要求客户端证书，本实现总是发送；消息内容不影响握手。
			if !certsSeen {
				return c.abort(alertUnexpectedMessage, "unexpected CertificateRequest")
			}
		case typeServerHelloDone:
			if !skeSeen {
				return c.abort(alertUnexpectedMessage, "ServerHelloDone without ServerKeyExchange")
			}
			break read
		default:
			return c.abort(alertUnexpectedMessage, "unexpected handshake message of type %d", typ)
		}
	}

	// 证书顺序与节点一致：签名证书、签名证书的证书链、加密证书。
	client := &c.config.Certificate
	certs := append([]*smx509.Certificate{client.SignCertificate}, client.SignChain...)
	if err := c.writeHandshake(certificateMessage(append(certs, client.EncCertificate))); err != nil {
		return err
	}

	// 预主密钥：版本号加 46 字节随机，用节点的加密证书公钥加密。
	preMaster := make([]byte, preMasterSecretLen)
	preMaster[0], preMaster[1] = 0x03, 0x03
	if _, err := io.ReadFull(c.rand, preMaster[2:]); err != nil {
		return err
	}
	encrypted, err := sm2PublicKey(c.encCert).EncryptAsn1(preMaster, c.rand)
	if err != nil {
		return fmt.Errorf("gmtls: encrypt the pre-master secret: %v", err)
	}
	exchange := append(appendUint16(nil, uint16(len(encrypted))), encrypted...)
	if err := c.writeHandshake(handshakeHeader(typeClientKeyExchange, exchange)); err != nil {
		return err
	}

	// 节点按“对握手消息的 SM3 摘要直接签名”验证 CertificateVerify，不带 ZA。
	// 摘要覆盖从 ClientHello 到客户端 Certificate 的全部握手消息。
	verify, err := signDigest(client.SignPrivateKey, sm3Sum(c.hash), c.rand)
	if err != nil {
		return fmt.Errorf("gmtls: sign CertificateVerify: %v", err)
	}
	signed := append([]byte{sigAlgHashSM3, sigAlgSignatureECDSA, byte(len(verify) >> 8), byte(len(verify))}, verify...)
	if err := c.writeHandshake(handshakeHeader(typeCertificateVerify, signed)); err != nil {
		return err
	}

	master := prf(preMaster, prfSeed(seedMasterSecret, c.clientRandom, c.serverRandom), masterSecretLen)
	keyBlock := prf(master, prfSeed(seedKeyExpansion, c.serverRandom, c.clientRandom), keyBlockLen)
	states, err := newCipherStates(keyBlock)
	if err != nil {
		return err
	}

	if err := c.writeRecord(recordTypeChangeCipherSpec, []byte{1}); err != nil {
		return err
	}
	c.out = states.client
	finished := prf(master, prfSeed(seedClientFinished, sm3Sum(c.hash)), finishedLength)
	if err := c.writeHandshake(handshakeHeader(typeFinished, finished)); err != nil {
		return err
	}

	// 节点拒绝客户端证书或 CertificateVerify 时不发 ChangeCipherSpec，直接回一个 fatal 警报。
	var typ byte
	var data []byte
	for {
		var err error
		typ, data, err = c.readRecord()
		if err != nil {
			return err
		}
		if typ != recordTypeAlert {
			break
		}
		if err := c.handleAlert(data); err != nil {
			if err == io.EOF {
				err = fmt.Errorf("gmtls: the node closed the connection before ChangeCipherSpec")
			}
			return err
		}
	}
	if typ != recordTypeChangeCipherSpec || !bytes.Equal(data, []byte{1}) {
		return c.abort(alertUnexpectedMessage, "expected ChangeCipherSpec, got record type %d", typ)
	}
	c.in = states.server
	hashLen := len(c.hash)
	typ, body, err := c.readHandshakeMessage()
	if err != nil {
		return err
	}
	if typ != typeFinished {
		return c.abort(alertUnexpectedMessage, "expected the node's Finished, got handshake message of type %d", typ)
	}
	want := prf(master, prfSeed(seedServerFinished, sm3Sum(c.hash[:hashLen])), finishedLength)
	if !bytes.Equal(body, want) {
		return c.abort(alertDecryptError, "the node's Finished does not verify")
	}
	return nil
}

// prfSeed 把 PRF 的种子拼起来：标签之后依次是 parts。
func prfSeed(label string, parts ...[]byte) []byte {
	var n int
	for _, p := range parts {
		n += len(p)
	}
	seed := make([]byte, 0, len(label)+n)
	seed = append(seed, label...)
	for _, p := range parts {
		seed = append(seed, p...)
	}
	return seed
}

// certificateMessage 组装 Certificate 消息（含握手头），证书按给定顺序排列。
func certificateMessage(certs []*smx509.Certificate) []byte {
	var body []byte
	for _, cert := range certs {
		body = appendUint24(body, len(cert.Raw))
		body = append(body, cert.Raw...)
	}
	message := appendUint24(nil, len(body))
	message = append(message, body...)
	return handshakeHeader(typeCertificate, message)
}

// setNodeCertificates 解析并验证节点的证书，记下加密证书。
func (c *Conn) setNodeCertificates(body []byte) error {
	certs, err := parseCertificates(body)
	if err != nil {
		return c.abort(alertDecodeError, "%v", err)
	}
	// 节点先放签名证书、再放它的证书链，最后一张是加密证书。
	if len(certs) < 2 {
		return c.abort(alertIllegalParameter, "node sent %d certificate(s), want a signing certificate, its chain and an encryption certificate", len(certs))
	}
	sign, enc := certs[0], certs[len(certs)-1]
	if isEncryptionCertificate(sign) || !isEncryptionCertificate(enc) {
		return c.abort(alertIllegalParameter, "node certificates are not a signing certificate, its chain and an encryption certificate")
	}
	if sm2PublicKey(sign) == nil || sm2PublicKey(enc) == nil {
		return c.abort(alertUnsupportedCertificate, "the node certificates do not carry SM2 keys")
	}
	if !c.config.InsecureSkipVerify {
		opts := smx509.VerifyOptions{
			Roots:         c.config.RootCAs,
			Intermediates: smx509.NewCertPool(),
			CurrentTime:   c.config.now(),
			KeyUsages:     []smx509.ExtKeyUsage{smx509.ExtKeyUsageAny},
		}
		for _, cert := range certs[1 : len(certs)-1] {
			opts.Intermediates.AddCert(cert)
		}
		for _, cert := range certs {
			if _, err := cert.Verify(opts); err != nil {
				return c.abort(alertBadCertificate, "the node certificate %q is not trusted: %v", cert.Subject.CommonName, err)
			}
		}
	}
	c.peerCerts, c.encCert = certs, enc
	return nil
}

// verifyServerKeyExchange 用节点的签名证书验证 ServerKeyExchange 的签名。
func (c *Conn) verifyServerKeyExchange(body []byte) error {
	sig, err := parseServerKeyExchange(body)
	if err != nil {
		return c.abort(alertDecodeError, "%v", err)
	}
	signed := serverKeyExchangeData(c.clientRandom, c.serverRandom, c.encCert.Raw)
	if !verifySignatureWithZA(sm2PublicKey(c.peerCerts[0]), signed, sig) {
		return c.abort(alertDecryptError, "the ServerKeyExchange signature does not verify")
	}
	return nil
}

// abort 发出 fatal 警报并返回握手错误。警报发不出去不影响结果。
func (c *Conn) abort(desc byte, format string, a ...interface{}) error {
	err := fmt.Errorf("gmtls: "+format, a...)
	c.writeMu.Lock()
	alert, _ := c.appendRecord(nil, recordTypeAlert, []byte{alertLevelFatal, desc})
	c.conn.Write(alert)
	c.writeErr = err
	c.writeMu.Unlock()
	return err
}

// writeHandshake 发出一条握手消息（含 4 字节头），并把它计入握手摘要。
func (c *Conn) writeHandshake(message []byte) error {
	c.hash = append(c.hash, message...)
	return c.writeRecord(recordTypeHandshake, message)
}

func (c *Conn) writeRecord(typ byte, data []byte) error {
	record, err := c.appendRecord(nil, typ, data)
	if err != nil {
		return err
	}
	_, err = c.conn.Write(record)
	if err != nil {
		c.writeErr = err
	}
	return err
}

// readHandshakeMessage 读出节点的下一条握手消息（含 4 字节头），并把它计入握手摘要。
// 一条记录可以带多条握手消息，一条握手消息也可以跨多条记录。
func (c *Conn) readHandshakeMessage() (byte, []byte, error) {
	for {
		if len(c.msgBuf) >= 4 {
			n := int(c.msgBuf[1])<<16 | int(c.msgBuf[2])<<8 | int(c.msgBuf[3])
			if n > maxHandshake {
				return 0, nil, c.abort(alertDecodeError, "oversize handshake message of %d bytes", n)
			}
			if len(c.msgBuf) >= 4+n {
				message := append([]byte(nil), c.msgBuf[:4+n]...)
				c.msgBuf = c.msgBuf[4+n:]
				c.hash = append(c.hash, message...)
				return message[0], message[4:], nil
			}
		}
		before := len(c.msgBuf)
		typ, data, err := c.readRecord()
		if err != nil {
			return 0, nil, err
		}
		switch typ {
		case recordTypeHandshake:
			c.msgBuf = append(c.msgBuf, data...)
		case recordTypeAlert:
			if err := c.handleAlert(data); err != nil {
				return 0, nil, err
			}
		default:
			return 0, nil, c.abort(alertUnexpectedMessage, "unexpected record type %d during the handshake", typ)
		}
		if len(c.msgBuf) > before {
			c.idleRecords = 0
		} else if c.idleRecords++; c.idleRecords > maxIdleRecords {
			return 0, nil, c.abort(alertUnexpectedMessage, "the node sent %d records carrying no data in a row", c.idleRecords)
		}
	}
}
