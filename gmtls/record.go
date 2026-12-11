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
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/tjfoc/gmsm/sm4"
)

// 记录层内容类型（RFC 5246 §5.1）。
const (
	recordTypeChangeCipherSpec byte = 20
	recordTypeAlert            byte = 21
	recordTypeHandshake        byte = 22
	recordTypeApplicationData  byte = 23
)

const (
	recordHeaderLen = 5            // 记录头：类型(1) + 版本(2) + 长度(2)
	maxPlaintext    = 1 << 14      // 一条记录的明文上限
	maxCiphertext   = 1<<14 + 2048 // 一条记录的密文上限（含显式 IV 与填充）
	maxHandshake    = 1 << 14      // 一条握手消息的上限
	sm4BlockSize    = 16           // SM4 分组长度，也是 CBC 的 IV 长度
	recordVersion   = 0x0303       // 记录头与 MAC 中的版本号：TLS 1.2
)

var errBadRecordMAC = errors.New("gmtls: bad record MAC")

// cipherState 是一个方向的记录层状态：HMAC-SM3 密钥、SM4-CBC 密钥与记录序列号。
// 每条记录的密文负载为：显式 IV(16) ‖ SM4-CBC(明文 ‖ MAC(32) ‖ 填充)，
// MAC = HMAC-SM3(mac, seq(8) ‖ 类型(1) ‖ 版本(2) ‖ 明文长度(2) ‖ 明文)。
type cipherState struct {
	mac   []byte
	key   []byte
	seq   uint64
	block cipher.Block
}

func newCipherState(macKey, sm4Key []byte) (*cipherState, error) {
	block, err := newSM4Block(sm4Key)
	if err != nil {
		return nil, err
	}
	return &cipherState{mac: macKey, key: sm4Key, block: block}, nil
}

// cipherStates 是握手派生出的两个记录层状态：client 给本端发送用，server 给对端发送用。
type cipherStates struct {
	client, server *cipherState
}

// newCipherStates 按 RFC 5246 §6.3 的顺序切分 key_block：
// client MAC ‖ server MAC ‖ client key ‖ server key ‖ client IV ‖ server IV。
// SM4-CBC 每条记录自带显式 IV，最后两段不用。
func newCipherStates(keyBlock []byte) (cipherStates, error) {
	clientMAC, rest := keyBlock[:sm3DigestSize], keyBlock[sm3DigestSize:]
	serverMAC, rest := rest[:sm3DigestSize], rest[sm3DigestSize:]
	clientKey, rest := rest[:sm4BlockSize], rest[sm4BlockSize:]
	serverKey, _ := rest[:sm4BlockSize], rest[sm4BlockSize:]
	client, err := newCipherState(clientMAC, clientKey)
	if err != nil {
		return cipherStates{}, err
	}
	server, err := newCipherState(serverMAC, serverKey)
	if err != nil {
		return cipherStates{}, err
	}
	return cipherStates{client: client, server: server}, nil
}

func newSM4Block(key []byte) (cipher.Block, error) {
	return sm4.NewCipher(key)
}

// encrypt 返回一条记录的密文负载并递增序列号。iv 必须是 sm4BlockSize 字节，
// 且每条记录重新生成（TLS 1.1 起的显式 IV）。
func (c *cipherState) encrypt(iv []byte, typ byte, plaintext []byte) []byte {
	payload := make([]byte, sm4BlockSize, sm4BlockSize+len(plaintext)+sm3DigestSize+sm4BlockSize)
	copy(payload, iv)
	payload = append(payload, plaintext...)
	payload = append(payload, c.recordMAC(typ, plaintext)...)
	padLen := sm4BlockSize - len(payload)%sm4BlockSize
	for i := 0; i < padLen; i++ {
		payload = append(payload, byte(padLen-1))
	}
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(payload[sm4BlockSize:], payload[sm4BlockSize:])
	c.seq++
	return payload
}

// recordMAC 计算一条记录的 MAC。
func (c *cipherState) recordMAC(typ byte, plaintext []byte) []byte {
	header := make([]byte, 13)
	binary.BigEndian.PutUint64(header, c.seq)
	header[8] = typ
	header[9], header[10] = recordVersion>>8, recordVersion&0xff
	binary.BigEndian.PutUint16(header[11:], uint16(len(plaintext)))
	return hmacSM3(c.mac, header, plaintext)
}

// decrypt 校验并解出一条记录的密文负载，返回明文并递增序列号。
// 填充不合法、长度不足与 MAC 不符都返回同一个错误；调用方收到错误后必须断开连接，
// 不能在同一条连接上继续读记录。
func (c *cipherState) decrypt(typ byte, payload []byte) ([]byte, error) {
	// 显式 IV(16) + 至少 MAC(32) + 填充(16) = 64
	if len(payload) < 2*sm4BlockSize+sm3DigestSize || len(payload)%sm4BlockSize != 0 {
		return nil, errBadRecordMAC
	}
	plain := make([]byte, len(payload)-sm4BlockSize)
	cipher.NewCBCDecrypter(c.block, payload[:sm4BlockSize]).CryptBlocks(plain, payload[sm4BlockSize:])

	// 以下对 padding 与 MAC 的判断都不随记录内容提前返回，避免把 padding 是否合法
	// 泄露成时间差；MAC 所覆盖的数据长度仍随 padding 变化，这一点没有做恒定时间处理。
	padLen := int(plain[len(plain)-1])
	toRemove := padLen + 1
	ok := subtle.ConstantTimeLessOrEq(1, toRemove)
	ok &= subtle.ConstantTimeLessOrEq(toRemove, sm4BlockSize)
	for i := 0; i < sm4BlockSize; i++ {
		inPad := subtle.ConstantTimeLessOrEq(i+1, toRemove)
		eq := subtle.ConstantTimeByteEq(plain[len(plain)-1-i], byte(padLen))
		ok &= subtle.ConstantTimeSelect(inPad, eq, 1)
	}
	dataEnd := subtle.ConstantTimeSelect(ok, len(plain)-toRemove, sm3DigestSize)
	hasMAC := subtle.ConstantTimeLessOrEq(sm3DigestSize, dataEnd)
	dataEnd = subtle.ConstantTimeSelect(hasMAC, dataEnd, sm3DigestSize)
	data := plain[:dataEnd-sm3DigestSize]
	ok &= hasMAC
	ok &= subtle.ConstantTimeCompare(c.recordMAC(typ, data), plain[dataEnd-sm3DigestSize:dataEnd])
	if ok != 1 {
		return nil, errBadRecordMAC
	}
	c.seq++
	return data, nil
}
