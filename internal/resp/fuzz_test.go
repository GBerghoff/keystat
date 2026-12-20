package resp

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzReadValue(f *testing.F) {
	seeds := [][]byte{
		[]byte("+OK\r\n"),
		[]byte("-ERR unknown command\r\n"),
		[]byte(":1000\r\n"),
		[]byte("$6\r\nfoobar\r\n"),
		[]byte("$-1\r\n"),
		[]byte("*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n"),
		[]byte("*-1\r\n"),
		[]byte("_\r\n"),
		[]byte("#t\r\n"),
		[]byte("#f\r\n"),
		[]byte(",1.23\r\n"),
		[]byte(",inf\r\n"),
		[]byte(",nan\r\n"),
		[]byte("(3492890328409238509324850943850943825024385\r\n"),
		[]byte("!21\r\nSYNTAX invalid syntax\r\n"),
		[]byte("=15\r\ntxt:Some string\r\n"),
		[]byte("%2\r\n+first\r\n:1\r\n+second\r\n:2\r\n"),
		[]byte("~3\r\n+a\r\n+b\r\n+c\r\n"),
		[]byte("|1\r\n+key-popularity\r\n%2\r\n$1\r\na\r\n,0.1923\r\n$1\r\nb\r\n,0.0012\r\n*2\r\n:2039123\r\n:9543892\r\n"),
		[]byte(">2\r\n+message\r\n+hello\r\n"),
		[]byte("*1000000\r\n"),
		[]byte("$67108864\r\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		v, err := ReadValue(bufio.NewReader(bytes.NewReader(data)))
		if err != nil {
			return
		}
		_ = v.AsString()
		_ = v.AsBytes()
		_, _ = v.AsInt64()
		_, _ = v.AsFloat64()
		_, _ = v.AsSlice()
		_, _ = v.AsStringSlice()
		_, _ = v.AsStringMap()
		_ = v.ErrCode()
		_ = v.ToJSONValue()
	})
}
