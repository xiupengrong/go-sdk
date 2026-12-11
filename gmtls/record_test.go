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
	"encoding/hex"
	"testing"
)

// 记录层向量由 OpenSSL 3.2.4 独立产生（不是本包自己算自己比）：
//   - MAC：openssl mac HMAC（摘要 SM3），输入是 seq‖type‖0303‖len‖明文；
//   - 密文：openssl enc -nopad -sm4-cbc，输入是 明文‖MAC‖填充，填充与 TLS 一致
//     （补 i 个值为 i-1 的字节，i = 16 - 长度 mod 16）。
const (
	vectorSM4Key   = "000102030405060708090a0b0c0d0e0f"
	vectorMACKey   = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	vectorRecordIV = "101112131415161718191a1b1c1d1e1f"
	vectorSeq      = 5
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func vectorState() *cipherState {
	state, err := newCipherState(unhex(vectorMACKey), unhex(vectorSM4Key))
	if err != nil {
		panic(err)
	}
	state.seq = vectorSeq
	return state
}

var recordVectors = []struct {
	name string
	// 向量按应用数据记录生成。
	pt  string // 明文，十六进制
	mac string // OpenSSL 算出的记录 MAC
	ct  string // OpenSSL 对 明文‖MAC‖填充 的 SM4-CBC 密文
}{
	{"short message", "68656c6c6f20776f726c64", "6710b27a3637bc90fbdccc8431c776c854c8427cc1d0de6c73f326e8ccd98277",
		"17318e0fd24e1214ff5ed6baf14ec52e94bcf0d95e12bba4b99b5125055263ea6d51bd88df95050a5cc4d607c12b48c1"},
	{"empty fragment", "", "2654762df886bc5c34cba3346be09cdcfa2058fcd8cbb5b45c36b2179ec4c631",
		"5729191baebd02f463897833654f6d0cb7320c18ccf51a1f360e9015a4b1cb9e18969fc2661fc66bb4edbca50b41eb94"},
	{"one byte of padding", repeat("41", 207), "290a7d65997ce850fd23042ede6a65556b9dcb655b8f9fcb17a379db3267d2b4",
		"883fe0f180b069a60a8828073b7b18ad5fc248937cc2d74c94d7138c3a2f1dd137f8f25939c07b08dea973919f4aabd1496322049d991b60e96133bb085de776f42084f6d685521ebe74beef9f708d1212fd1a38c7ae45c6127cee76d370d7cfeb730847dc3ce6342b6b3b216cef0ee9d9ef5746e4a7efa7a2ef589d5beaedbf610305058cce98222c9c4b100d63944b63bd8cc60a82e5c60432422a4dcbaaa4c80fda5eab6c69a8f572d914473aa3596067a6db803f56efd421bcdf88820f58e5269e420c373d8c59c50d789173bf0ac5f4d9f2474de41fc87b88063efcc08e0dabbe586d6f4c8eca674daf4271379b"},
	{"block minus one", repeat("42", 335), "f77685e7875a037891ce0b11af0e1dc033c3d1a7ea7a9a2abb8f736990140a70",
		"c5d1e3b81f6192ad4353a252a6cbeb75385568a80f1975598819aa97ac76190a90a57610046c5a8faac4b3db2bc0884230b1b15699e41d0ee3665eb05cb1879fa3831b12f3d9396f3cdbe4944bc1feda33c744b5d0283247b8cd8caa8726f344a76232d80d2e71cab15dc1633c8b99f10ff01c989e1fbb65830c8dac6e31bba2c709ac155f97e74be316f2ba82ccceb23e7a59d5fd90e8ec426afa5c63b1daccb0e8535e458b3664b3c726ed739482551e7cf8b6896b0a115f876b64e58053a1132e1926c6c3ca902afe9448937fd4c467f38125d2e21d2c47a3d87d6db38f72bf2798a6d80877c1f5f1509319ae4b59ee5ed4e6dc71b00447a7cd6a5f4a4a3d351d6772c51997d035245c36c9a96da87b17ca164243989a74d4ec85ee712e5c87564bc096535672949d0b369a7ba28d2f67ba804f6f182154aaca95a97e825a78fa7d55573fdfe68f3af42cd76c42548b2f63608df55ed2d4b25e76f90b1b894d44f1d3536e86b47e1ce39ec87cb8de"},
	{"full block of padding", repeat("43", 16), "02061e1bf12be5f6f02fce5a6e1efec0166cce755c9232e6f42dda53acf1a1a1",
		"d7eb6e34f336f0c46279856bb1395b8ea0fc00fa1ee329adb2de25deb9677df0308659331c25102c7f7044a0d3d26bdf5336b7bb4535585c6438968a8a010559"},
}

func TestCipherStateEncryptMatchesOpenSSL(t *testing.T) {
	for _, v := range recordVectors {
		state := vectorState()
		want, err := hex.DecodeString(vectorRecordIV + v.ct)
		if err != nil {
			t.Fatal(err)
		}
		got := state.encrypt(unhex(vectorRecordIV), recordTypeApplicationData, unhex(v.pt))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: ciphertext = %x, want %x", v.name, got, want)
		}
		if state.seq != vectorSeq+1 {
			t.Errorf("%s: sequence number = %d after encrypt, want %d", v.name, state.seq, vectorSeq+1)
		}
	}
}

// 解密方向单独对 OpenSSL 的密文验证：能还原明文并校验 MAC，说明去填充、
// MAC 输入与 SM4-CBC 解密都与 OpenSSL 一致，而不只是自己加密的自己能解。
func TestCipherStateDecryptOpenSSLCiphertext(t *testing.T) {
	for _, v := range recordVectors {
		state := vectorState()
		wantMAC, _ := hex.DecodeString(v.mac)
		if got := state.recordMAC(recordTypeApplicationData, unhex(v.pt)); !bytes.Equal(got, wantMAC) {
			t.Errorf("%s: record MAC = %x, want %x", v.name, got, wantMAC)
		}
		got, err := state.decrypt(recordTypeApplicationData, unhex(vectorRecordIV+v.ct))
		if err != nil {
			t.Errorf("%s: decrypt: %v", v.name, err)
			continue
		}
		if !bytes.Equal(got, unhex(v.pt)) {
			t.Errorf("%s: plaintext = %x, want %s", v.name, got, v.pt)
		}
		if state.seq != vectorSeq+1 {
			t.Errorf("%s: sequence number = %d after decrypt, want %d", v.name, state.seq, vectorSeq+1)
		}
	}
}

// 长度取遍 MAC 与填充的各种边界，并含一条记录的上限。
func TestCipherStateRoundTrip(t *testing.T) {
	lengths := make([]int, 0, 68)
	for n := 0; n <= 2*sm4BlockSize+sm3DigestSize+1; n++ {
		lengths = append(lengths, n)
	}
	lengths = append(lengths, 100, maxPlaintext)
	iv := unhex(vectorRecordIV)
	for _, typ := range []byte{recordTypeHandshake, recordTypeAlert, recordTypeApplicationData} {
		for _, n := range lengths {
			sender, receiver := vectorState(), vectorState()
			pt := make([]byte, n)
			for i := range pt {
				pt[i] = byte(i)
			}
			got, err := receiver.decrypt(typ, sender.encrypt(iv, typ, pt))
			if err != nil {
				t.Errorf("type %d, %d bytes: decrypt: %v", typ, n, err)
				continue
			}
			if !bytes.Equal(got, pt) {
				t.Errorf("type %d, %d bytes: plaintext = %x, want %x", typ, n, got, pt)
			}
			if sender.seq != vectorSeq+1 || receiver.seq != vectorSeq+1 {
				t.Errorf("type %d, %d bytes: sequence numbers = %d/%d, want %d", typ, n, sender.seq, receiver.seq, vectorSeq+1)
			}
		}
	}
}

func TestCipherStateDecryptBindsTypeAndSequence(t *testing.T) {
	iv := unhex(vectorRecordIV)
	payload := vectorState().encrypt(iv, recordTypeHandshake, []byte("hello world"))

	other := vectorState()
	other.seq++
	if _, err := other.decrypt(recordTypeHandshake, payload); err == nil {
		t.Errorf("decrypt accepted a record MACed with another sequence number")
	}
	other = vectorState()
	if _, err := other.decrypt(recordTypeApplicationData, payload); err == nil {
		t.Errorf("decrypt accepted a record MACed as another record type")
	}
}

func TestCipherStateDecryptRejectsTampering(t *testing.T) {
	iv := unhex(vectorRecordIV)
	sender, receiver := vectorState(), vectorState()
	payload := sender.encrypt(iv, recordTypeHandshake, []byte("hello world"))

	flipped := append([]byte{}, payload...)
	flipped[len(flipped)-1] ^= 0x01
	bad := [][]byte{
		flipped,
		payload[:sm4BlockSize+sm3DigestSize], // 不足以放 MAC 与填充
		payload[:len(payload)-sm4BlockSize],
		payload[:len(payload)-1], // 不是整块
	}
	for _, b := range bad {
		if _, err := receiver.decrypt(recordTypeHandshake, b); err == nil {
			t.Errorf("decrypt accepted a tampered payload of %d bytes", len(b))
		}
	}
	// 被拒绝的记录不占用序列号，原记录仍然可解。
	if _, err := receiver.decrypt(recordTypeHandshake, payload); err != nil {
		t.Errorf("decrypt rejected the intact record after rejecting tampered ones: %v", err)
	}
}

// 11 字节明文 + 32 字节 MAC 凑不成整块，补 5 字节：
// 载荷 = 显式 IV(16) + 密文(48)，显式 IV 原样放在最前面。
func TestCipherStateEncryptFormatsPayload(t *testing.T) {
	iv := unhex(vectorRecordIV)
	got := vectorState().encrypt(iv, recordTypeApplicationData, []byte("hello world"))
	if len(got) != 64 {
		t.Fatalf("payload length = %d, want 64", len(got))
	}
	if !bytes.Equal(got[:sm4BlockSize], iv) {
		t.Errorf("explicit IV = %x, want %x", got[:sm4BlockSize], iv)
	}
}

// key_block 取 0..127 的递增字节，每一段落到哪里一目了然。
func TestNewCipherStatesSplitsKeyBlockInRFCOrder(t *testing.T) {
	keyBlock := make([]byte, keyBlockLen)
	for i := range keyBlock {
		keyBlock[i] = byte(i)
	}
	states, err := newCipherStates(keyBlock)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name         string
		state        *cipherState
		macLo, macHi int
		keyLo, keyHi int
	}{
		{"client", states.client, 0, 32, 64, 80},
		{"server", states.server, 32, 64, 80, 96},
	}
	for _, w := range want {
		if !bytes.Equal(w.state.mac, keyBlock[w.macLo:w.macHi]) {
			t.Errorf("%s MAC key = %x, want keyBlock[%d:%d]", w.name, w.state.mac, w.macLo, w.macHi)
		}
		if !bytes.Equal(w.state.key, keyBlock[w.keyLo:w.keyHi]) {
			t.Errorf("%s SM4 key = %x, want keyBlock[%d:%d]", w.name, w.state.key, w.keyLo, w.keyHi)
		}
	}
}
