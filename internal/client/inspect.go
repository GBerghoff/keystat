package client

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/GBerghoff/keystat/internal/redact"
	"github.com/GBerghoff/keystat/internal/resp"
)

const (
	defaultInspectCount  = 20
	maxStringPreviewByte = 4096
)

// InspectKey performs bounded, read-only metadata and content inspection for key,
// redacting sensitive text and formatting binary or vector payloads safely.
func (c *Client) InspectKey(ctx context.Context, key string, count int) (*KeyInspection, error) {
	if count <= 0 {
		count = defaultInspectCount
	}

	typeVal, err := c.Do(ctx, "TYPE", key)
	if err != nil {
		return nil, err
	}
	keyType := strings.TrimSpace(typeVal.AsString())
	out := &KeyInspection{
		Key:    redact.SanitizeInline(key),
		Type:   redact.SanitizeInline(keyType),
		PTTLMs: -2,
	}
	if keyType == "" || keyType == "none" {
		out.Type = "none"
		return out, nil
	}
	out.Exists = true

	c.populateKeyMetadata(ctx, key, out)

	switch keyType {
	case "string":
		c.inspectStringKey(ctx, key, count, out)
	case "hash":
		c.inspectHashKey(ctx, key, count, out)
	case "list":
		c.inspectListKey(ctx, key, count, out)
	case "set":
		c.inspectSetKey(ctx, key, count, out)
	case "zset":
		c.inspectZSetKey(ctx, key, count, out)
	case "stream":
		c.inspectStreamKey(ctx, key, count, out)
	case "ReJSON-RL", "json":
		c.inspectJSONKey(ctx, key, count, out)
	}
	return out, nil
}

func (c *Client) populateKeyMetadata(ctx context.Context, key string, out *KeyInspection) {
	if v, err := c.Do(ctx, "PTTL", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.PTTLMs = n
		}
	}
	if v, err := c.Do(ctx, "MEMORY", "USAGE", key, "SAMPLES", "5"); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.MemoryBytes = n
		}
	} else {
		out.Warnings = append(out.Warnings, fmt.Sprintf("MEMORY USAGE unavailable: %s", err.Error()))
	}
	if v, err := c.Do(ctx, "OBJECT", "ENCODING", key); err == nil && !v.IsNull() {
		out.Encoding = redact.SanitizeInline(v.AsString())
	}
	if v, err := c.Do(ctx, "OBJECT", "IDLETIME", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.IdleSeconds = n
		}
	}
}

func (c *Client) inspectStringKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "STRLEN", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	endIdx := strconv.Itoa(maxStringPreviewByte - 1)
	v, err := c.Do(ctx, "GETRANGE", key, "0", endIdx)
	if err != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("GETRANGE failed: %s", err.Error()))
		return
	}
	raw := v.AsBytes()
	if out.Length == 0 && len(raw) > 0 {
		out.Length = int64(len(raw))
	}
	out.Truncated = out.Length > int64(len(raw))

	if dims, ok := detectFloat32Vector(raw, out.Length); ok {
		out.IsBinary = true
		out.IsVector = true
		out.VectorDims = dims
		out.StringPreview = fmt.Sprintf("<float32 vector %d dims, %d bytes>", dims, out.Length)
		return
	}
	if isBinaryPayload(raw) {
		out.IsBinary = true
		out.StringPreview = fmt.Sprintf("<binary %d bytes>", out.Length)
		return
	}

	if !out.Truncated {
		if keys := extractJSONTopKeys(raw, count); len(keys) > 0 {
			out.JSONKeys = keys
		}
	}
	out.StringPreview = redact.RedactString(string(raw))
}

func (c *Client) inspectHashKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "HLEN", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	v, err := c.Do(ctx, "HSCAN", key, "0", "COUNT", strconv.Itoa(count))
	if err != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("HSCAN failed: %s", err.Error()))
		return
	}
	parts, ok := v.AsSlice()
	if !ok || len(parts) < 2 {
		return
	}
	kvs, ok := parts[1].AsSlice()
	if !ok {
		return
	}
	fields := make([]HashField, 0, min(len(kvs)/2, count))
	for i := 0; i+1 < len(kvs) && len(fields) < count; i += 2 {
		fields = append(fields, HashField{
			Field: formatSampleValue(kvs[i]),
			Value: formatSampleValue(kvs[i+1]),
		})
	}
	out.HashFields = fields
	out.Truncated = out.Length > int64(len(fields))
}

func (c *Client) inspectListKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "LLEN", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	v, err := c.Do(ctx, "LRANGE", key, "0", strconv.Itoa(count-1))
	if err != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("LRANGE failed: %s", err.Error()))
		return
	}
	elems, ok := v.AsSlice()
	if !ok {
		return
	}
	items := make([]string, len(elems))
	for i, e := range elems {
		items[i] = formatSampleValue(e)
	}
	out.ListItems = items
	out.Truncated = out.Length > int64(len(items))
}

func (c *Client) inspectSetKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "SCARD", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	v, err := c.Do(ctx, "SSCAN", key, "0", "COUNT", strconv.Itoa(count))
	if err != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("SSCAN failed: %s", err.Error()))
		return
	}
	parts, ok := v.AsSlice()
	if !ok || len(parts) < 2 {
		return
	}
	elems, ok := parts[1].AsSlice()
	if !ok {
		return
	}
	limit := min(len(elems), count)
	members := make([]string, limit)
	for i := range limit {
		members[i] = formatSampleValue(elems[i])
	}
	out.SetMembers = members
	out.Truncated = out.Length > int64(len(members))
}

func (c *Client) inspectZSetKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "ZCARD", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	v, err := c.Do(ctx, "ZRANGE", key, "0", strconv.Itoa(count-1), "WITHSCORES")
	if err != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("ZRANGE failed: %s", err.Error()))
		return
	}
	elems, ok := v.AsSlice()
	if !ok {
		return
	}
	members := make([]ZSetMember, 0, len(elems)/2)
	for i := 0; i+1 < len(elems); i += 2 {
		score, _ := elems[i+1].AsFloat64()
		members = append(members, ZSetMember{
			Member: formatSampleValue(elems[i]),
			Score:  score,
		})
	}
	out.ZSetMembers = members
	out.Truncated = out.Length > int64(len(members))
}

func (c *Client) inspectStreamKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "XLEN", key); err == nil {
		if n, ok := v.AsInt64(); ok {
			out.Length = n
		}
	}
	if v, err := c.Do(ctx, "XREVRANGE", key, "+", "-", "COUNT", strconv.Itoa(count)); err == nil {
		out.StreamEntries = parseStreamEntries(v)
		out.Truncated = out.Length > int64(len(out.StreamEntries))
	}
	if v, err := c.Do(ctx, "XINFO", "GROUPS", key); err == nil {
		out.StreamGroups = parseXInfoGroups(v)
	}
}

func (c *Client) inspectJSONKey(ctx context.Context, key string, count int, out *KeyInspection) {
	if v, err := c.Do(ctx, "JSON.OBJKEYS", key, "$"); err == nil {
		keys := flattenJSONKeysReply(v, count)
		out.JSONKeys = keys
		out.Length = int64(len(keys))
	}
	if v, err := c.Do(ctx, "JSON.OBJLEN", key, "$"); err == nil {
		if n, ok := firstIntFromReply(v); ok {
			out.Length = n
			out.Truncated = n > int64(len(out.JSONKeys))
		}
	}
	if v, err := c.Do(ctx, "JSON.GET", key, "$"); err == nil && !v.IsNull() {
		raw := v.AsString()
		if len(raw) > maxStringPreviewByte {
			raw = raw[:maxStringPreviewByte]
			out.Truncated = true
		}
		out.StringPreview = redact.RedactString(raw)
	}
}

func parseStreamEntries(v resp.Value) []StreamEntry {
	rows, ok := v.AsSlice()
	if !ok || len(rows) == 0 {
		return nil
	}
	entries := make([]StreamEntry, 0, len(rows))
	for _, row := range rows {
		parts, ok := row.AsSlice()
		if !ok || len(parts) < 2 {
			continue
		}
		id := redact.SanitizeInline(parts[0].AsString())
		fieldsMap := make(map[string]string)
		if fm, ok := parts[1].AsStringMap(); ok {
			for fk, fv := range fm {
				fieldsMap[redact.SanitizeInline(fk)] = formatSampleValue(fv)
			}
		}
		entries = append(entries, StreamEntry{ID: id, Fields: fieldsMap})
	}
	return entries
}

func flattenJSONKeysReply(v resp.Value, limit int) []string {
	elems, ok := v.AsSlice()
	if !ok || len(elems) == 0 {
		return nil
	}
	if inner, ok := elems[0].AsSlice(); ok {
		elems = inner
	}
	n := min(len(elems), limit)
	keys := make([]string, 0, n)
	for i := range n {
		if s := redact.SanitizeInline(elems[i].AsString()); s != "" {
			keys = append(keys, s)
		}
	}
	sort.Strings(keys)
	return keys
}

func firstIntFromReply(v resp.Value) (int64, bool) {
	if n, ok := v.AsInt64(); ok {
		return n, true
	}
	if elems, ok := v.AsSlice(); ok && len(elems) > 0 {
		return elems[0].AsInt64()
	}
	return 0, false
}

func formatSampleValue(v resp.Value) string {
	raw := v.AsBytes()
	if isBinaryPayload(raw) {
		return fmt.Sprintf("<binary %d bytes>", len(raw))
	}
	return redact.RedactString(string(raw))
}

func isBinaryPayload(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if !utf8.Valid(b) {
		return true
	}
	ctrl := 0
	for _, c := range b {
		if c == 0 {
			return true
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			ctrl++
		}
	}
	return ctrl*10 > len(b)
}

func detectFloat32Vector(sample []byte, totalLen int64) (int, bool) {
	if totalLen < 128 || totalLen%4 != 0 || len(sample) < 128 || len(sample)%4 != 0 {
		return 0, false
	}
	if utf8.Valid(sample) && !hasNullByte(sample) {
		return 0, false
	}
	nFloats := len(sample) / 4
	nonZero := 0
	inRange := 0
	for i := range nFloats {
		bits := binary.LittleEndian.Uint32(sample[i*4 : i*4+4])
		f := float64(math.Float32frombits(bits))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		if f != 0 {
			nonZero++
		}
		if math.Abs(f) <= 100.0 {
			inRange++
		}
	}
	if nonZero*4 < nFloats || inRange*10 < nFloats*9 {
		return 0, false
	}
	dims := totalLen / 4
	if dims > math.MaxInt {
		return math.MaxInt, true
	}
	return int(dims), true
}

func hasNullByte(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

func extractJSONTopKeys(raw []byte, limit int) []string {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || len(obj) == 0 {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, redact.SanitizeInline(k))
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:limit]
	}
	return keys
}
