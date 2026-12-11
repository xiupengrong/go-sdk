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

// Package gmtls 实现连接 FISCO BCOS 2.x 国密 channel 的 TLS 客户端。
//
// 节点打开 sm_crypto_channel 后，channel 端口上跑的是 TASSL 的国密 TLS。本包按
// ECC_SM4_CBC_SM3（0xE013）套件与它握手：记录层版本号与握手流程沿用 TLS 1.2，
// 下面几处不同：
//
//   - 证书是 SM2 双证书，签名证书与加密证书各用一把密钥，握手时按密钥用途区分；
//   - 预主密钥用节点的加密证书公钥做 SM2 加密；ServerKeyExchange 的签名按
//     GB/T 32918 带 ZA，CertificateVerify 的签名对握手消息的 SM3 摘要不带 ZA；
//   - 密钥派生与 Finished 用 SM3 的 P_hash，记录的 MAC 是 HMAC-SM3，加密是 SM4-CBC。
//
// 本包只有客户端，只支持这一个套件：不支持 ECC_SM4_SM3（0xE011，SM2 密钥协商）、
// 会话恢复、压缩与扩展。节点证书按 Config.RootCAs 验证证书链，不校验主机名
// （节点证书不含主机名信息）。
//
// 记录层的去填充与 MAC 比较不随记录内容提前返回，但 CBC 套件整体没有做针对计时攻击的
// 恒定时间处理，SM2 签名用的大数运算也不是恒定时间的。节点的 channel 端口应当只在
// 可信网络内开放。
//
// 这是与 go-sdk 的 crypto/tls 并列的另一套实现：它不实现通用 TLS，也不要用它连接
// 标准 TLS 服务端。
package gmtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/tjfoc/gmsm/sm2"
	smx509 "github.com/tjfoc/gmsm/x509"
)

// Certificate 是 SDK 连接国密 channel 用的双证书。
type Certificate struct {
	// SignCertificate 用来签名 CertificateVerify，节点把它当作 SDK 的身份。
	SignCertificate *smx509.Certificate
	// SignChain 是签名证书的证书链（中间 CA），不含 SignCertificate。
	SignChain []*smx509.Certificate
	// SignPrivateKey 是签名证书的私钥。
	SignPrivateKey *sm2.PrivateKey
	// EncCertificate 是加密证书，握手时发给节点。
	EncCertificate *smx509.Certificate
}

// LoadCertificate 从 PEM 里装载双证书。signCertificate 可以含多张证书，第一张是
// 签名证书、其后是证书链；signKey 是签名证书的私钥（PKCS#8）；
// encCertificate 是加密证书。
func LoadCertificate(signCertificate, signKey, encCertificate []byte) (Certificate, error) {
	certs, err := parseCertificatesPEM(signCertificate)
	if err != nil {
		return Certificate{}, fmt.Errorf("gmtls: signing certificate: %v", err)
	}
	if len(certs) == 0 {
		return Certificate{}, errors.New("gmtls: no signing certificate")
	}
	if isEncryptionCertificate(certs[0]) {
		return Certificate{}, errors.New("gmtls: the first certificate in signCertificate has an encryption key usage")
	}
	if sm2PublicKey(certs[0]) == nil {
		return Certificate{}, errors.New("gmtls: the signing certificate does not carry an SM2 key")
	}
	enc, err := parseCertificatesPEM(encCertificate)
	if err != nil {
		return Certificate{}, fmt.Errorf("gmtls: encryption certificate: %v", err)
	}
	if len(enc) != 1 {
		return Certificate{}, errors.New("gmtls: encCertificate must hold exactly one certificate")
	}
	if !isEncryptionCertificate(enc[0]) {
		return Certificate{}, errors.New("gmtls: encCertificate has no encryption key usage")
	}
	if sm2PublicKey(enc[0]) == nil {
		return Certificate{}, errors.New("gmtls: the encryption certificate does not carry an SM2 key")
	}
	key, err := smx509.ReadPrivateKeyFromPem(signKey, nil)
	if err != nil {
		return Certificate{}, fmt.Errorf("gmtls: signing private key: %v", err)
	}
	pub := certs[0].PublicKey.(*ecdsa.PublicKey)
	if key.D == nil || key.X.Cmp(pub.X) != 0 || key.Y.Cmp(pub.Y) != 0 {
		return Certificate{}, errors.New("gmtls: the signing private key does not match the signing certificate")
	}
	return Certificate{
		SignCertificate: certs[0],
		SignChain:       certs[1:],
		SignPrivateKey:  key,
		EncCertificate:  enc[0],
	}, nil
}

// parseCertificatesPEM 解码 PEM 里全部 CERTIFICATE 块，其它块忽略。
func parseCertificatesPEM(pemData []byte) ([]*smx509.Certificate, error) {
	var certs []*smx509.Certificate
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			return certs, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := smx509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
}

// Config 是国密 channel 客户端的配置。
type Config struct {
	// Certificate 是 SDK 的双证书。
	Certificate Certificate
	// RootCAs 是验证节点证书用的根证书。节点证书由自建 CA 签发，系统根证书里没有它，
	// 所以这里必须给出，除非 InsecureSkipVerify 为 true。
	RootCAs *smx509.CertPool
	// InsecureSkipVerify 为 true 时不验证节点证书，连接会失去对中间人的防护。
	InsecureSkipVerify bool
	// Rand 是随机源，nil 表示 crypto/rand.Reader。
	Rand io.Reader
	// Time 返回当前时间，用来检查节点证书的有效期，nil 表示 time.Now。
	Time func() time.Time
}

// validate 检查配置是否足够完成握手。
func (c *Config) validate() error {
	if c == nil {
		return errors.New("gmtls: nil config")
	}
	cert := &c.Certificate
	if cert.SignCertificate == nil || cert.EncCertificate == nil || cert.SignPrivateKey == nil {
		return errors.New("gmtls: Config.Certificate must hold a signing certificate, its private key and an encryption certificate")
	}
	if !c.InsecureSkipVerify && c.RootCAs == nil {
		return errors.New("gmtls: Config.RootCAs is required unless Config.InsecureSkipVerify is set")
	}
	return nil
}

func (c *Config) random() io.Reader {
	if c.Rand != nil {
		return c.Rand
	}
	return rand.Reader
}

func (c *Config) now() time.Time {
	if c.Time != nil {
		return c.Time()
	}
	return time.Now()
}

// ConnectionState 握手完成后可以取到的信息。
type ConnectionState struct {
	// HandshakeComplete 在握手完成后为 true。
	HandshakeComplete bool
	// CipherSuite 是与节点协商出的套件，即 ECC_SM4_CBC_SM3。
	CipherSuite uint16
	// PeerCertificates 是节点发来的证书：签名证书、它的证书链、加密证书。
	PeerCertificates []*smx509.Certificate
	// EncryptionCertificate 是节点的加密证书，预主密钥用它加密后发出。
	EncryptionCertificate *smx509.Certificate
}

// Dial 连接 addr 并完成国密握手。
func Dial(network, addr string, config *Config) (*Conn, error) {
	return DialWithDialer(new(net.Dialer), network, addr, config)
}

// DialWithDialer 用 dialer 连接 addr 并完成国密握手。
// dialer.Timeout 同时限制握手时长；为 0 时握手不受时长限制。
func DialWithDialer(dialer *net.Dialer, network, addr string, config *Config) (*Conn, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	var (
		rawConn net.Conn
		err     error
	)
	if dialer.Timeout > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), dialer.Timeout)
		defer cancel()
		rawConn, err = dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := Client(rawConn, config)
		if err := conn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return conn, nil
	}
	rawConn, err = dialer.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	conn := Client(rawConn, config)
	if err := conn.Handshake(); err != nil {
		rawConn.Close()
		return nil, err
	}
	return conn, nil
}

// Client 在已有连接上创建国密 channel 客户端。握手在第一次调用 Handshake、
// Read 或 Write 时进行。
func Client(conn net.Conn, config *Config) *Conn {
	if config == nil {
		config = &Config{}
	}
	return &Conn{conn: conn, config: config, rand: config.random()}
}
