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
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const testTimeout = 10 * time.Second

type nodeResult struct {
	seen *nodeSeen
	err  error
}

// startNode 把假节点接到管道的一端。假节点完成握手后执行 after；after 返回后，
// 连接上后续的数据被读掉，直到客户端关闭连接（握手被拒绝的客户端会发一个警报再关闭）。
// 握手的观察结果经 observed 送出，after 的错误经 done 送出。
func startNode(t *testing.T, node *fakeNode, after func(*fakeNode, net.Conn) error) (net.Conn, <-chan nodeResult, <-chan error) {
	t.Helper()
	clientEnd, nodeEnd := net.Pipe()
	deadline := time.Now().Add(testTimeout)
	clientEnd.SetDeadline(deadline)
	nodeEnd.SetDeadline(deadline)
	observed := make(chan nodeResult, 1)
	done := make(chan error, 1)
	go func() {
		seen, err := node.serve(nodeEnd)
		observed <- nodeResult{seen, err}
		if err == nil {
			err = after(node, nodeEnd)
		}
		afterErr := err
		for err == nil {
			_, _, err = readTestRecord(nodeEnd)
		}
		done <- afterErr
	}()
	return clientEnd, observed, done
}

// echoN 让节点把接下来的 count 条应用数据记录各原样回显。
func echoN(count int) func(*fakeNode, net.Conn) error {
	return func(n *fakeNode, conn net.Conn) error {
		for i := 0; i < count; i++ {
			got, err := n.recv(conn)
			if err != nil {
				return err
			}
			if err := n.send(conn, got); err != nil {
				return err
			}
		}
		return nil
	}
}

// collectN 让节点收下 count 条应用数据记录并拼成一条消息回显；除最后一条外，
// 每条都必须恰好是一条记录的上限。
func collectN(count int) func(*fakeNode, net.Conn) error {
	return func(n *fakeNode, conn net.Conn) error {
		var got []byte
		for i := 0; i < count; i++ {
			plain, err := n.recv(conn)
			if err != nil {
				return err
			}
			if len(plain) > maxPlaintext || (i < count-1 && len(plain) != maxPlaintext) {
				return fmt.Errorf("node: record %d carries %d bytes, want %d", i, len(plain), maxPlaintext)
			}
			got = append(got, plain...)
		}
		return n.send(conn, got)
	}
}

// nothing 让节点握手后不再发送任何数据。
func nothing(*fakeNode, net.Conn) error { return nil }

func await(t *testing.T, observed <-chan nodeResult) *nodeSeen {
	t.Helper()
	select {
	case r := <-observed:
		if r.err != nil {
			t.Fatalf("node: %v", r.err)
		}
		return r.seen
	case <-time.After(testTimeout):
		t.Fatal("node did not finish the handshake")
		return nil
	}
}

func awaitDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("node: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("node did not finish")
	}
}

func TestHandshakeWithNode(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, observed, done := startNode(t, &fakeNode{t: t, tCA: ca, id: node}, echoN(1))
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	seen := await(t, observed)

	if !bytes.Equal(seen.clientRandom, conn.clientRandom) {
		t.Error("the node saw a different client random")
	}
	if len(seen.ciphers) != 1 || seen.ciphers[0] != cipherSuiteECCSM4CBCSM3 {
		t.Errorf("cipher suites offered = %X", seen.ciphers)
	}
	want := [][]byte{sdk.sign.Raw, sdk.enc.Raw}
	if len(seen.certificates) != len(want) {
		t.Fatalf("the node received %d certificates, want %d", len(seen.certificates), len(want))
	}
	for i := range want {
		if !bytes.Equal(seen.certificates[i], want[i]) {
			t.Errorf("certificate %d = %X, want %X", i, seen.certificates[i], want[i])
		}
	}
	if !seen.verifyOK {
		t.Error("the node could not verify the client's CertificateVerify")
	}
	if len(seen.preMaster) != preMasterSecretLen {
		t.Errorf("pre-master secret has %d bytes", len(seen.preMaster))
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete {
		t.Error("ConnectionState reports an incomplete handshake")
	}
	if len(state.PeerCertificates) != 3 || !bytes.Equal(state.PeerCertificates[0].Raw, node.sign.Raw) {
		t.Errorf("peer certificates = %v", state.PeerCertificates)
	}

	// 第一条应用数据之前节点会先发一个空分片，客户端要跳过它。
	message := bytes.Repeat([]byte{'x'}, 16)
	if _, err := conn.Write(message); err != nil {
		t.Fatalf("Write: %v", err)
	}
	echo := make([]byte, len(message))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(echo, message) {
		t.Fatal("the echoed message differs from what was sent")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	awaitDone(t, done)
}

// 一次 Write 超过一条记录的上限时被拆成多条记录，对端按记录重组后得到原文。
func TestWriteSplitsIntoRecords(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	message := bytes.Repeat([]byte{'y'}, 2*maxPlaintext+100)
	raw, observed, done := startNode(t, &fakeNode{t: t, tCA: ca, id: node}, collectN(3))
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	if n, err := conn.Write(message); err != nil || n != len(message) {
		t.Fatalf("Write returned %d, %v; want %d, <nil>", n, err, len(message))
	}
	echo := make([]byte, len(message))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(echo, message) {
		t.Fatal("the echoed message differs from what was sent")
	}
	await(t, observed)
	conn.Close()
	awaitDone(t, done)
}

func TestHandshakeVerifiesNodeCertificates(t *testing.T) {
	ca := newTestCA(t)
	other := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	foreign := other.issue("node0", "node")
	for _, c := range []struct {
		name string
		node *testIdentity
		skip bool
	}{
		{"trusted node", node, false},
		{"node from another CA", foreign, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, observed, done := startNode(t, &fakeNode{t: t, tCA: ca, id: c.node}, nothing)
			conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool(), InsecureSkipVerify: c.skip})
			if err := conn.Handshake(); err != nil {
				t.Fatalf("handshake failed: %v", err)
			}
			await(t, observed)
			conn.Close()
			awaitDone(t, done)
		})
	}
	t.Run("node from another CA is rejected", func(t *testing.T) {
		raw, _, _ := startNode(t, &fakeNode{t: t, tCA: ca, id: foreign}, nothing)
		conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
		if err := conn.Handshake(); err == nil {
			t.Fatal("handshake succeeded although the node certificate is not trusted")
		}
		raw.Close()
	})
}

func TestHandshakeRejectsBadServerKeyExchangeSignature(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, _, _ := startNode(t, &fakeNode{t: t, tCA: ca, id: node, tamperSKE: true}, nothing)
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	err := conn.Handshake()
	if err == nil {
		t.Fatal("handshake succeeded although the ServerKeyExchange signature does not verify")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("ServerKeyExchange")) {
		t.Fatalf("error does not name the ServerKeyExchange: %v", err)
	}
	raw.Close()
}

func TestHandshakeRejectsBadFinished(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, _, _ := startNode(t, &fakeNode{t: t, tCA: ca, id: node, badFinished: true}, nothing)
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	if err := conn.Handshake(); err == nil {
		t.Fatal("handshake succeeded although the node's Finished is wrong")
	}
	if _, err := conn.Write([]byte("secret")); err == nil {
		t.Fatal("data can be sent over a connection whose handshake failed")
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("data can be read from a connection whose handshake failed")
	}
	raw.Close()
}

func TestHandshakeReportsAlert(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, _, _ := startNode(t, &fakeNode{t: t, tCA: ca, id: node, alert: 42}, nothing)
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	err := conn.Handshake()
	if err == nil {
		t.Fatal("handshake succeeded although the node sent an alert")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("bad certificate")) {
		t.Fatalf("error does not describe the alert: %v", err)
	}
	raw.Close()
}

func TestHandshakeRejectsNodeCertificatesWithoutEncryptionCertificate(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, _, _ := startNode(t, &fakeNode{t: t, tCA: ca, id: node, onlySignCertificate: true}, nothing)
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	_, err := conn.Write([]byte("hello"))
	if err == nil || !strings.Contains(err.Error(), "its chain and an encryption certificate") {
		t.Errorf("handshake error = %v, want it to name the missing node certificates", err)
	}
}

// 随机源出问题时写必须失败：显式 IV 不能退化成可预测的值，连接也不能因此坏掉。
func TestWriteFailsWhenRandomSourceFails(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	raw, _, done := startNode(t, &fakeNode{t: t, tCA: ca, id: node}, echoN(0))
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake failed: %v", err)
	}
	working := conn.rand
	conn.rand = failingReader{}
	if n, err := conn.Write([]byte("hello")); err == nil || n != 0 {
		t.Errorf("Write = %d, %v with a failing random source, want 0 and an error", n, err)
	}
	// 写方向就此失效：同一次写里更早的记录可能已经用掉序列号，不能留下对端验不过的连接。
	conn.rand = working
	if _, err := conn.Write([]byte("hello")); err == nil {
		t.Error("Write succeeded again after the random source had failed")
	}
	conn.Close()
	awaitDone(t, done)
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// 节点在第一条应用数据之前会发一个空分片，Read 跳过它；但对端不能靠不停地发
// 空分片或警告级警报让 Read 永远不返回。
func TestReadGivesUpOnEndlessEmptyRecords(t *testing.T) {
	ca := newTestCA(t)
	node, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	flood := func(node *fakeNode, conn net.Conn) error {
		// 内存管道没有缓冲：一边写空分片，一边要把客户端放弃时发的警报读走。
		go io.Copy(io.Discard, conn)
		for i := 0; i < 64; i++ {
			payload := node.out.encrypt(randomBytes(t, sm4BlockSize), recordTypeApplicationData, nil)
			if err := writeTestRecord(conn, recordTypeApplicationData, payload); err != nil {
				return nil // 客户端已经放弃并关闭连接
			}
		}
		return nil
	}
	raw, _, done := startNode(t, &fakeNode{t: t, tCA: ca, id: node}, flood)
	conn := Client(raw, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err == nil || n != 0 || !strings.Contains(err.Error(), "carrying no data") {
		t.Errorf("Read = %q, %v, want an error saying the node sent records carrying no data", buf[:n], err)
	}
	conn.Close()
	awaitDone(t, done)
}

// 握手期间同理：对端不能靠空的握手记录让握手停住不报错。
func TestHandshakeGivesUpOnEndlessEmptyRecords(t *testing.T) {
	ca := newTestCA(t)
	_, sdk := ca.issue("node0", "node"), ca.issue("sdk", "sdk")
	clientEnd, nodeEnd := net.Pipe()
	release := make(chan struct{})
	go func() {
		defer nodeEnd.Close()
		go func() {
			<-release
			nodeEnd.Close()
		}()
		// 内存管道没有缓冲：ClientHello 与客户端放弃时发的警报都要有人读走。
		go io.Copy(io.Discard, nodeEnd)
		for i := 0; i < 64; i++ {
			if err := writeTestRecord(nodeEnd, recordTypeHandshake, nil); err != nil {
				return
			}
		}
		// 不主动关闭连接：握手必须靠自己发现对端没有进展。
		<-release
	}()
	conn := Client(clientEnd, &Config{Certificate: sdk.load(t), RootCAs: ca.pool()})
	result := make(chan error, 1)
	go func() { result <- conn.Handshake() }()
	var err error
	select {
	case err = <-result:
	case <-time.After(testTimeout):
		t.Error("handshake did not return while the node kept sending empty records")
	}
	close(release)
	if err == nil || !strings.Contains(err.Error(), "carrying no data") {
		t.Errorf("handshake error = %v, want it to say the node sent records carrying no data", err)
	}
}
