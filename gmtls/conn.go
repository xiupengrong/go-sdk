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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	smx509 "github.com/tjfoc/gmsm/x509"
)

// 警报级别与本实现用到的警报描述（RFC 5246 §7.4）。
const (
	alertLevelWarning byte = 1
	alertLevelFatal   byte = 2

	alertCloseNotify       byte = 0
	alertUnexpectedMessage byte = 10
	alertHandshakeFailure  byte = 40
	alertBadCertificate    byte = 42
	alertIllegalParameter  byte = 47
	alertDecodeError       byte = 50
	alertDecryptError      byte = 51
	alertInternalError     byte = 80
)

// maxIdleRecords 是连续多少条不带数据的记录之后放弃读取：握手期间的空记录与警告级警报，
// 握手之后的空分片。节点只在第一条应用数据之前发一个空分片。
const maxIdleRecords = 16

var alertText = map[byte]string{
	0: "close notify", 10: "unexpected message", 20: "bad record MAC", 40: "handshake failure",
	42: "bad certificate", 43: "unsupported certificate", 45: "certificate expired",
	46: "certificate unknown", 47: "illegal parameter", 48: "unknown certificate authority",
	50: "decode error", 51: "decrypt error", 70: "protocol version", 80: "internal error",
}

var errShortWrite = errors.New("gmtls: short write")

// Conn 是一条国密 channel 连接。它实现 net.Conn：一个 goroutine 读、另一个写，
// 与 crypto/tls.Conn 的用法相同。
type Conn struct {
	conn   net.Conn
	config *Config
	rand   io.Reader

	// 握手只做一次：第一个需要握手的 goroutine 持 handshakeMu 执行，其余等它结束。
	handshakeMu  sync.Mutex
	handshaked   int32 // atomic：1 表示握手已结束，结果见 handshakeErr
	handshakeErr error

	hash         []byte // 全部握手消息的原始字节，Finished 的输入
	msgBuf       []byte // 已解出、尚未凑成完整握手消息的字节
	clientRandom []byte
	serverRandom []byte
	cipherSuite  uint16
	peerCerts    []*smx509.Certificate
	encCert      *smx509.Certificate

	// out（写）与 in（读）在收到或发出 ChangeCipherSpec 之后才非 nil。
	in, out *cipherState
	raw     []byte // 底层连接读入、尚未凑成完整记录的字节
	plain   []byte // 已解出、尚未被 Read 取走的应用数据

	readErr       error
	idleRecords   int    // 连续读到的、没有带来数据的记录数
	readBuf       []byte // readRecord 的读缓冲，重复使用
	writeMu       sync.Mutex
	writeErr      error
	closeOnce     sync.Once
	closeErr      error
	closeNotified int32
}

// Handshake 完成国密握手。重复调用返回第一次的结果。
func (c *Conn) Handshake() error {
	return c.ensureHandshake()
}

// HandshakeContext 同 Handshake，但 ctx 结束时中止握手并关闭连接。
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if atomic.LoadInt32(&c.handshaked) == 1 {
		return c.handshakeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		c.ensureHandshake()
		close(done)
	}()
	select {
	case <-done:
		return c.handshakeErr
	case <-ctx.Done():
		// 关闭底层连接，让卡在读写的握手返回。
		c.conn.Close()
		<-done
		return ctx.Err()
	}
}

func (c *Conn) ensureHandshake() error {
	if atomic.LoadInt32(&c.handshaked) == 1 {
		return c.handshakeErr
	}
	c.handshakeMu.Lock()
	defer c.handshakeMu.Unlock()
	if atomic.LoadInt32(&c.handshaked) == 0 {
		c.handshakeErr = c.runHandshake()
		atomic.StoreInt32(&c.handshaked, 1)
	}
	return c.handshakeErr
}

// ConnectionState 返回当前的连接状态；握手完成前 PeerCertificates 为空。
func (c *Conn) ConnectionState() ConnectionState {
	state := ConnectionState{CipherSuite: c.cipherSuite}
	state.HandshakeComplete = atomic.LoadInt32(&c.handshaked) == 1 && c.handshakeErr == nil
	if state.HandshakeComplete {
		state.PeerCertificates = c.peerCerts
		state.EncryptionCertificate = c.encCert
	}
	return state
}

// Read 从连接读出应用数据。节点发来 close_notify 之后返回 io.EOF。
// 读超时按底层连接的错误原样返回（net.Error 且 Timeout() 为 true），连接仍可继续读。
func (c *Conn) Read(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	for len(c.plain) == 0 {
		typ, data, err := c.readRecord()
		if err != nil {
			c.readErr = fatal(err)
			return 0, err
		}
		switch typ {
		case recordTypeApplicationData:
			// 节点在第一条应用数据之前会发一个空分片，落到这里时 plain 仍为空，循环继续。
			c.plain = data
		case recordTypeAlert:
			if err := c.handleAlert(data); err != nil {
				c.readErr = err
				return 0, err
			}
		default:
			err := fmt.Errorf("gmtls: unexpected record type %d after the handshake", typ)
			c.readErr = err
			return 0, err
		}
		if len(c.plain) > 0 {
			c.idleRecords = 0
		} else if c.idleRecords++; c.idleRecords > maxIdleRecords {
			c.readErr = errIdleRecords(c.idleRecords)
			return 0, c.readErr
		}
	}
	n := copy(p, c.plain)
	c.plain = c.plain[n:]
	return n, nil
}

// errIdleRecords 是对端连续发出不带数据的记录、读取已经没有进展时的错误。
func errIdleRecords(n int) error {
	return fmt.Errorf("gmtls: the node sent %d records carrying no data in a row", n)
}

// fatal 返回让连接不可再用的读错误；读超时不算，返回 nil。
func fatal(err error) error {
	var e net.Error
	if errors.As(err, &e) && e.Timeout() {
		return nil
	}
	return err
}

// handleAlert 处理一条 alert 记录：close_notify 返回 io.EOF，警告级警报返回 nil，
// 致命警报返回描述它的错误。
func (c *Conn) handleAlert(data []byte) error {
	if len(data) != 2 {
		return fmt.Errorf("gmtls: malformed alert of %d bytes", len(data))
	}
	if data[1] == alertCloseNotify {
		atomic.StoreInt32(&c.closeNotified, 1)
		return io.EOF
	}
	if data[0] == alertLevelWarning {
		return nil
	}
	return fmt.Errorf("gmtls: received alert: %s", alertName(data[1]))
}

func alertName(desc byte) string {
	if name, ok := alertText[desc]; ok {
		return name
	}
	return fmt.Sprintf("alert %d", desc)
}

// Write 把 p 作为应用数据发给节点，超过一条记录上限时拆成多条记录。
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.ensureHandshake(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	var records []byte
	for sent := 0; sent < len(p); {
		n := len(p) - sent
		if n > maxPlaintext {
			n = maxPlaintext
		}
		var err error
		records, err = c.appendRecord(records, recordTypeApplicationData, p[sent:sent+n])
		if err != nil {
			// 同一次写里更早的记录可能已经用掉序列号，之后的记录对端验不过，写方向就此失效。
			c.writeErr = err
			return 0, err
		}
		sent += n
	}
	if len(records) == 0 {
		return 0, nil
	}
	n, err := c.conn.Write(records)
	if err == nil && n < len(records) {
		err = errShortWrite
	}
	if err != nil {
		c.writeErr = err
		return 0, err
	}
	return len(p), nil
}

// appendRecord 把一条记录追加到 out：记录头之后是负载，写方向加密后负载为
// 显式 IV 与密文。随机源出问题时返回错误：显式 IV 不能退化成可预测的值。
func (c *Conn) appendRecord(out []byte, typ byte, data []byte) ([]byte, error) {
	payload := data
	if c.out != nil {
		iv := make([]byte, sm4BlockSize)
		if _, err := io.ReadFull(c.rand, iv); err != nil {
			return nil, fmt.Errorf("gmtls: generate the explicit IV: %v", err)
		}
		payload = c.out.encrypt(iv, typ, data)
	}
	out = append(out, typ, 0x03, 0x03, byte(len(payload)>>8), byte(len(payload)))
	return append(out, payload...), nil
}

// Close 通知节点连接到此结束并关闭底层连接；没有正在进行的写时才发 close_notify。
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if atomic.LoadInt32(&c.handshaked) == 1 && c.handshakeErr == nil &&
			atomic.LoadInt32(&c.closeNotified) == 0 && c.writeMu.TryLock() {
			if c.writeErr == nil {
				alert, _ := c.appendRecord(nil, recordTypeAlert, []byte{alertLevelWarning, alertCloseNotify})
				c.conn.Write(alert)
			}
			c.writeMu.Unlock()
		}
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

func (c *Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

var _ net.Conn = (*Conn)(nil)

// readRecord 读出下一条记录并解密。底层连接读超时时错误原样返回，
// 已读到的字节留在缓冲里供下一次调用继续。
func (c *Conn) readRecord() (byte, []byte, error) {
	for {
		if len(c.raw) >= recordHeaderLen {
			n := int(c.raw[3])<<8 | int(c.raw[4])
			if n > maxCiphertext {
				return 0, nil, fmt.Errorf("gmtls: oversize record of %d bytes", n)
			}
			if len(c.raw) >= recordHeaderLen+n {
				typ := c.raw[0]
				payload := append([]byte(nil), c.raw[recordHeaderLen:recordHeaderLen+n]...)
				c.raw = c.raw[recordHeaderLen+n:]
				return c.openRecord(typ, payload)
			}
		}
		if c.readBuf == nil {
			c.readBuf = make([]byte, 16*1024)
		}
		m, err := c.conn.Read(c.readBuf)
		c.raw = append(c.raw, c.readBuf[:m]...)
		if err != nil {
			return 0, nil, err
		}
	}
}

// openRecord 解密一条记录并检查内容类型。
func (c *Conn) openRecord(typ byte, payload []byte) (byte, []byte, error) {
	if c.in != nil {
		plain, err := c.in.decrypt(typ, payload)
		if err != nil {
			return 0, nil, err
		}
		payload = plain
	}
	switch typ {
	case recordTypeChangeCipherSpec, recordTypeAlert, recordTypeHandshake, recordTypeApplicationData:
		return typ, payload, nil
	}
	return 0, nil, fmt.Errorf("gmtls: record type %d", typ)
}
