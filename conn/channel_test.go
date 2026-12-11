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
	"encoding/binary"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// fakeChannelNode 按节点的 Channel 协议应答，连接是内存管道，不经过 TLS：
// 这里只验证会话用的是拨号函数给的连接，握手本身由各拨号入口自己负责。
// RPC 应答把请求的 method 原样放进 JSON-RPC 的 result，用来确认请求确实送达。
type fakeChannelNode struct {
	t          *testing.T
	dialed     int32
	closed     chan struct{} // 最近一条连接结束
	drop       chan struct{} // 收到信号后节点主动断开
	subscribed chan struct{} // 每收到一次 topic 订阅发一个信号，会话重新订阅是重连流程的最后一步
}

func newFakeChannelNode(t *testing.T, drop chan struct{}) *fakeChannelNode {
	return &fakeChannelNode{t: t, closed: make(chan struct{}), drop: drop, subscribed: make(chan struct{}, 16)}
}

// dial 每调用一次建立一条到假节点的连接。
func (n *fakeChannelNode) dial() (net.Conn, error) {
	client, server := net.Pipe()
	atomic.AddInt32(&n.dialed, 1)
	n.closed = make(chan struct{})
	go n.serve(server)
	return client, nil
}

func (n *fakeChannelNode) dialCount() int {
	return int(atomic.LoadInt32(&n.dialed))
}

func (n *fakeChannelNode) serve(conn net.Conn) {
	closed := n.closed
	defer close(closed)
	defer conn.Close()
	if n.drop != nil {
		go func() {
			select {
			case <-n.drop:
				conn.Close()
			case <-closed:
			}
		}()
	}
	var buf []byte
	received := make([]byte, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		m, err := conn.Read(received)
		buf = append(buf, received[:m]...)
		for len(buf) >= messageHeaderLength {
			length := binary.BigEndian.Uint32(buf[:4])
			if uint32(len(buf)) < length {
				break
			}
			n.reply(conn, buf[:length])
			buf = buf[length:]
		}
		if err != nil {
			return
		}
	}
}

func (n *fakeChannelNode) reply(conn net.Conn, request []byte) {
	msgType := binary.BigEndian.Uint16(request[4:6])
	var body string
	switch msgType {
	case clientHandshake:
		body = `{"protocol":3,"nodeVersion":"2.11.1"}`
	case amopSubscribeTopics:
		n.subscribed <- struct{}{}
		body = ""
	case rpcMessage:
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(request[messageHeaderLength:], &req); err != nil {
			n.t.Errorf("malformed rpc request: %v", err)
			return
		}
		body = `{"id":` + string(req.ID) + `,"jsonrpc":"2.0","result":` + quote(req.Method) + `}`
	default:
		return // 心跳等不需要应答
	}
	response := make([]byte, messageHeaderLength, messageHeaderLength+len(body))
	copy(response, request[:messageHeaderLength])
	binary.BigEndian.PutUint32(response[:4], uint32(messageHeaderLength+len(body)))
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	// 写失败说明连接已经断开（模拟断线之后缓冲里可能还有没处理的请求），不是测试失败。
	if _, err := conn.Write(append(response, body...)); err != nil {
		return
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestChannelClientTalksOverDialedConnection(t *testing.T) {
	node := newFakeChannelNode(t, nil)
	c, err := dialChannel("fake-node", 1, node.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got string
	if err := c.Call(&got, "getBlockNumber", 1); err != nil {
		t.Fatalf("call: %v", err)
	}
	if got != "getBlockNumber" {
		t.Errorf("result = %q, want the method the fake node received", got)
	}
	if node.dialCount() != 1 {
		t.Errorf("dialed %d times, want 1", node.dialCount())
	}
}

func TestChannelClientCloseClosesDialedConnection(t *testing.T) {
	node := newFakeChannelNode(t, nil)
	c, err := dialChannel("fake-node", 1, node.dial)
	if err != nil {
		t.Fatal(err)
	}
	closed := node.closed
	c.Close()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the connection stays open after Close")
	}
}
