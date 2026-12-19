package client

import (
	"strings"
	"unicode/utf8"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

// DisableWrite switches the client into strict read-only guard mode.
func (c *Client) DisableWrite() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.target != nil {
		c.target.AllowWrite = false
	}
	c.mu.Unlock()
}

// RedactReply scrubs sensitive credentials, password hashes, and inline tokens
// from a raw RESP command response based on the executed command arguments.
func RedactReply(args []string, v resp.Value) resp.Value {
	if len(args) >= 2 {
		cmd := strings.ToUpper(strings.TrimSpace(args[0]))
		sub := strings.ToUpper(strings.TrimSpace(args[1]))
		switch {
		case cmd == "CONFIG" && sub == "GET":
			return redactConfigGetReply(v)
		case cmd == "ACL" && sub == "LIST":
			return redactACLListReply(v)
		case cmd == "ACL" && sub == "GETUSER":
			return redactACLGetUserReply(v)
		case cmd == "SLOWLOG" && sub == "GET":
			return redactSlowlogGetReply(v)
		}
	}
	return redactValueRecursive(v)
}

func redactConfigGetReply(v resp.Value) resp.Value {
	switch v.Kind {
	case resp.KindMap:
		cp := v
		cp.KV = make([]resp.KeyValue, len(v.KV))
		for i, kv := range v.KV {
			keyStr := kv.Key.AsString()
			cp.KV[i] = resp.KeyValue{
				Key: redactValueRecursive(kv.Key),
				Val: redactConfigEntryValue(keyStr, kv.Val),
			}
		}
		return cp
	case resp.KindArray:
		cp := v
		cp.Elems = make([]resp.Value, len(v.Elems))
		for i := 0; i < len(v.Elems); i += 2 {
			cp.Elems[i] = redactValueRecursive(v.Elems[i])
			if i+1 < len(v.Elems) {
				cp.Elems[i+1] = redactConfigEntryValue(v.Elems[i].AsString(), v.Elems[i+1])
			}
		}
		return cp
	default:
		return redactValueRecursive(v)
	}
}

func redactConfigEntryValue(key string, val resp.Value) resp.Value {
	if redact.IsSensitiveConfigKey(key) {
		if val.AsString() != "" {
			return replaceScalarText(val, redact.RedactedPlaceholder)
		}
		return val
	}
	if s := val.AsString(); s != "" {
		if redacted := redact.RedactConfigValue(key, s); redacted != s && isTextKind(val.Kind) {
			return replaceScalarText(val, redact.RedactString(redacted))
		}
	}
	return redactValueRecursive(val)
}

func redactACLListReply(v resp.Value) resp.Value {
	if v.Kind != resp.KindArray && v.Kind != resp.KindSet {
		return redactValueRecursive(v)
	}
	cp := v
	cp.Elems = make([]resp.Value, len(v.Elems))
	for i, elem := range v.Elems {
		if isTextKind(elem.Kind) {
			masked := redact.RedactString(redact.RedactACLRule(elem.AsString()))
			cp.Elems[i] = replaceScalarText(elem, masked)
		} else {
			cp.Elems[i] = redactValueRecursive(elem)
		}
	}
	return cp
}

func redactACLGetUserReply(v resp.Value) resp.Value {
	switch v.Kind {
	case resp.KindMap:
		cp := v
		cp.KV = make([]resp.KeyValue, len(v.KV))
		for i, kv := range v.KV {
			val := redactValueRecursive(kv.Val)
			if strings.EqualFold(kv.Key.AsString(), "passwords") {
				val = redactPasswordList(kv.Val)
			}
			cp.KV[i] = resp.KeyValue{
				Key: redactValueRecursive(kv.Key),
				Val: val,
			}
		}
		return cp
	case resp.KindArray:
		cp := v
		cp.Elems = make([]resp.Value, len(v.Elems))
		for i := 0; i < len(v.Elems); i += 2 {
			cp.Elems[i] = redactValueRecursive(v.Elems[i])
			if i+1 < len(v.Elems) {
				if strings.EqualFold(v.Elems[i].AsString(), "passwords") {
					cp.Elems[i+1] = redactPasswordList(v.Elems[i+1])
				} else {
					cp.Elems[i+1] = redactValueRecursive(v.Elems[i+1])
				}
			}
		}
		return cp
	default:
		return redactValueRecursive(v)
	}
}

func redactPasswordList(v resp.Value) resp.Value {
	if v.Kind != resp.KindArray && v.Kind != resp.KindSet {
		return redactValueRecursive(v)
	}
	cp := v
	cp.Elems = make([]resp.Value, len(v.Elems))
	for i, elem := range v.Elems {
		if isTextKind(elem.Kind) {
			cp.Elems[i] = replaceScalarText(elem, redact.RedactedPlaceholder)
		} else {
			cp.Elems[i] = redactValueRecursive(elem)
		}
	}
	return cp
}

func redactSlowlogGetReply(v resp.Value) resp.Value {
	if v.Kind != resp.KindArray && v.Kind != resp.KindSet {
		return redactValueRecursive(v)
	}
	cp := v
	cp.Elems = make([]resp.Value, len(v.Elems))
	for i, entry := range v.Elems {
		cp.Elems[i] = redactSlowlogEntry(entry)
	}
	return cp
}

func redactSlowlogEntry(entry resp.Value) resp.Value {
	if entry.Kind != resp.KindArray || len(entry.Elems) < 4 {
		return redactValueRecursive(entry)
	}
	cp := entry
	cp.Elems = make([]resp.Value, len(entry.Elems))
	for i, elem := range entry.Elems {
		if i == 3 {
			cp.Elems[i] = redactSlowlogArgs(elem)
			continue
		}
		cp.Elems[i] = redactValueRecursive(elem)
	}
	return cp
}

func redactSlowlogArgs(v resp.Value) resp.Value {
	if v.Kind != resp.KindArray && v.Kind != resp.KindSet {
		return redactValueRecursive(v)
	}
	rawArgs, ok := v.AsStringSlice()
	if !ok {
		return redactValueRecursive(v)
	}
	redactedArgs := redact.RedactCommandArgs(rawArgs)
	cp := v
	cp.Elems = make([]resp.Value, len(v.Elems))
	for i, elem := range v.Elems {
		if i < len(redactedArgs) && isTextKind(elem.Kind) {
			if redactedArgs[i] == redact.RedactedPlaceholder {
				cp.Elems[i] = replaceScalarText(elem, redactedArgs[i])
				continue
			}
			if elem.Kind == resp.KindBulkString && len(elem.Bytes) > 0 && !utf8.Valid(elem.Bytes) {
				cp.Elems[i] = elem
				continue
			}
			if redactedArgs[i] != rawArgs[i] {
				cp.Elems[i] = replaceScalarText(elem, redactedArgs[i])
				continue
			}
		}
		cp.Elems[i] = redactValueRecursive(elem)
	}
	return cp
}

func redactValueRecursive(v resp.Value) resp.Value {
	switch v.Kind {
	case resp.KindSimpleString, resp.KindError:
		cp := v
		cp.Str = redact.RedactString(cp.Str)
		return cp
	case resp.KindBulkString, resp.KindVerbatimString:
		return redactBytesOrString(v)
	case resp.KindArray, resp.KindSet:
		cp := v
		cp.Elems = make([]resp.Value, len(v.Elems))
		for i, elem := range v.Elems {
			cp.Elems[i] = redactValueRecursive(elem)
		}
		return cp
	case resp.KindMap:
		cp := v
		cp.KV = make([]resp.KeyValue, len(v.KV))
		for i, kv := range v.KV {
			cp.KV[i] = resp.KeyValue{
				Key: redactValueRecursive(kv.Key),
				Val: redactValueRecursive(kv.Val),
			}
		}
		return cp
	default:
		return v
	}
}

func redactBytesOrString(v resp.Value) resp.Value {
	cp := v
	if len(cp.Bytes) > 0 {
		if !utf8.Valid(cp.Bytes) {
			return cp
		}
		orig := string(cp.Bytes)
		redacted := redact.RedactString(orig)
		if redacted != orig {
			cp.Bytes = []byte(redacted)
			cp.Str = redacted
		}
		return cp
	}
	if cp.Str != "" && utf8.ValidString(cp.Str) {
		redacted := redact.RedactString(cp.Str)
		if redacted != cp.Str {
			cp.Str = redacted
			cp.Bytes = []byte(redacted)
		}
	}
	return cp
}

func isTextKind(k resp.Kind) bool {
	return k == resp.KindSimpleString || k == resp.KindBulkString || k == resp.KindVerbatimString || k == resp.KindError
}

func replaceScalarText(v resp.Value, replacement string) resp.Value {
	cp := v
	switch cp.Kind {
	case resp.KindSimpleString, resp.KindError:
		cp.Str = replacement
	case resp.KindBulkString, resp.KindVerbatimString:
		cp.Str = replacement
		cp.Bytes = []byte(replacement)
	}
	return cp
}
