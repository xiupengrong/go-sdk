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
	"testing"
	"time"
)

// drain 丢掉 ch 里已有的全部信号。
func drain(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func TestChannelClientRedialsAfterConnectionLoss(t *testing.T) {
	drop := make(chan struct{}, 1)
	node := newFakeChannelNode(t, drop)
	c, err := dialChannel("fake-node", 1, node.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got string
	if err := c.Call(&got, "first"); err != nil {
		t.Fatalf("call before any drop: %v", err)
	}
	for i := 1; i <= 2; i++ {
		// 之前那条连接上的订阅信号清掉，下面等到的才是新连接上的。
		drain(node.subscribed)
		drop <- struct{}{}
		// 等会话在新连接上重新订阅（重连流程的最后一步）再发请求：重连进行中
		// hc.c 在被读写，既有实现没有同步，这里不去踩它。
		select {
		case <-node.subscribed:
		case <-time.After(5 * time.Second):
			t.Fatalf("the session did not resubscribe after drop %d", i)
		}
		if err := c.Call(&got, "call "+string(rune('0'+i))); err != nil {
			t.Fatalf("call after drop %d: %v", i, err)
		}
		// 一次断线只重拨一次：重连后的连接不能被读循环再丢掉重拨。
		time.Sleep(200 * time.Millisecond)
		if n := node.dialCount(); n != i+1 {
			t.Errorf("dialed %d times after %d connection losses, want %d", n, i, i+1)
		}
	}
}

// 连接不可用时 sendMessage 返回错误，但之前登记的响应必须撤掉：留在表里的响应
// 没有接收者，之后断线或关闭时在读循环里通知它，会带着锁一直卡住。
func TestChannelSendMessageDropsResponseWhenConnectionIsUnavailable(t *testing.T) {
	hc := &channelSession{responses: make(map[string]*channelResponse)}
	msg, err := newChannelMessage(clientHandshake, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hc.sendMessage(msg); err == nil {
		t.Fatal("sendMessage succeeded without a connection")
	}
	if len(hc.responses) != 0 {
		t.Errorf("%d responses stay registered after sendMessage failed", len(hc.responses))
	}
}
