// MySQL value conversion, fast JSON serialization, and error mapping onto docklet-driver-api shapes.
package main

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	mysql "github.com/go-sql-driver/mysql"
)

var (
	byteTokBuf [256][4]byte
	byteTokLen [256]uint8
)

func init() {
	for i := range 256 {
		s := "," + strconv.Itoa(i)
		copy(byteTokBuf[i][:], s)
		byteTokLen[i] = uint8(len(s))
	}
}

type byteArray []byte

func (b byteArray) MarshalJSON() ([]byte, error) {
	return appendBytes(make([]byte, 0, len(b)*4+4), b), nil
}

func appendBytes(dst, b []byte) []byte {
	if len(b) == 0 {
		return append(dst, '[', ']')
	}
	need := len(b)*4 + 4
	if cap(dst)-len(dst) < need {
		grown := make([]byte, len(dst), max(cap(dst)*2, len(dst)+need))
		copy(grown, dst)
		dst = grown
	}
	pos := len(dst)
	buf := dst[:pos+need]
	buf[pos] = '['
	pos++
	first := byteTokBuf[b[0]]
	firstLen := int(byteTokLen[b[0]]) - 1
	buf[pos], buf[pos+1], buf[pos+2] = first[1], first[2], first[3]
	pos += firstLen
	for _, v := range b[1:] {
		tok := byteTokBuf[v]
		buf[pos], buf[pos+1], buf[pos+2], buf[pos+3] = tok[0], tok[1], tok[2], tok[3]
		pos += int(byteTokLen[v])
	}
	buf[pos] = ']'
	return buf[:pos+1]
}

func appendJSONString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '"', '\\':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hex[b>>4], hex[b&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || r == '\u2028' || r == '\u2029' {
			dst = append(dst, s[start:i]...)
			if r == '\u2028' {
				dst = append(dst, `\u2028`...)
			} else if r == '\u2029' {
				dst = append(dst, `\u2029`...)
			} else {
				dst = append(dst, `\ufffd`...)
			}
			i += size
			start = i
		} else {
			i += size
		}
	}
	return append(append(dst, s[start:]...), '"')
}

func nonFiniteText(f float64) string {
	if math.IsNaN(f) {
		return "NaN"
	}
	if math.IsInf(f, 1) {
		return "Infinity"
	}
	return "-Infinity"
}

func (v Value) appendJSON(dst []byte) []byte {
	switch v.Type {
	case "null":
		return append(dst, `{"type":"null"}`...)
	case "bool":
		if b, _ := v.Value.(bool); b {
			return append(dst, `{"type":"bool","value":true}`...)
		}
		return append(dst, `{"type":"bool","value":false}`...)
	case "int":
		n, ok := v.Value.(int64)
		if !ok {
			if i, ok2 := v.Value.(int); ok2 {
				n = int64(i)
			}
		}
		return append(strconv.AppendInt(append(dst, `{"type":"int","value":`...), n, 10), '}')
	case "float":
		f, _ := v.Value.(float64)
		if f32, ok := v.Value.(float32); ok {
			f = float64(f32)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return append(appendJSONString(append(dst, `{"type":"text","value":`...), nonFiniteText(f)), '}')
		}
		return append(strconv.AppendFloat(append(dst, `{"type":"float","value":`...), f, 'g', -1, 64), '}')
	case "text":
		s, _ := v.Value.(string)
		return append(appendJSONString(append(dst, `{"type":"text","value":`...), s), '}')
	case "bytes":
		dst = append(dst, `{"type":"bytes","value":`...)
		switch b := v.Value.(type) {
		case byteArray:
			dst = appendBytes(dst, b)
		case []byte:
			dst = appendBytes(dst, b)
		default:
			dst = append(dst, "[]"...)
		}
		return append(dst, '}')
	}
	return append(appendJSONString(append(dst, `{"type":`...), v.Type), '}')
}

func (v Value) MarshalJSON() ([]byte, error) { return v.appendJSON(make([]byte, 0, 32)), nil }

func (r QueryResult) appendJSON(dst []byte) []byte {
	dst = appendJSONString(append(dst, `{"queryId":`...), r.QueryID)
	dst = append(dst, `,"columns":[`...)
	for i, c := range r.Columns {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = appendJSONString(append(dst, `{"name":`...), c.Name)
		dst = append(appendJSONString(append(dst, `,"dataType":`...), c.DataType), '}')
	}
	dst = append(dst, `],"rows":[`...)
	for i, row := range r.Rows {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, '[')
		for j, cell := range row {
			if j > 0 {
				dst = append(dst, ',')
			}
			dst = cell.appendJSON(dst)
		}
		dst = append(dst, ']')
	}
	dst = append(dst, `],"rowsAffected":`...)
	if r.RowsAffected == nil {
		dst = append(dst, "null"...)
	} else {
		dst = strconv.AppendInt(dst, *r.RowsAffected, 10)
	}
	dst = strconv.AppendBool(append(dst, `,"truncated":`...), r.Truncated)
	dst = strconv.AppendInt(append(dst, `,"elapsedMs":`...), r.ElapsedMs, 10)
	dst = strconv.AppendBool(append(dst, `,"inTransaction":`...), r.InTransaction)
	return append(dst, '}')
}

func (r QueryResult) MarshalJSON() ([]byte, error) {
	est := 128 + len(r.Columns)*48
	if len(r.Rows) > 0 {
		est += len(r.Rows) * max(1, len(r.Rows[0])) * 24
	}
	return r.appendJSON(make([]byte, 0, est)), nil
}

func mysqlErr(err error) (*mysql.MySQLError, bool) {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return me, true
	}
	return nil, false
}

func isAuthErrNumber(num uint16) bool {
	switch num {
	case 1044, 1045, 1698:
		return true
	}
	return false
}

func connectError(err error) *DatabaseError {
	if me, ok := mysqlErr(err); ok && isAuthErrNumber(me.Number) {
		return &DatabaseError{Code: "authenticationFailed"}
	}
	return &DatabaseError{Code: "connectionFailed", Message: err.Error()}
}

func queryErrorWithContext(err error, queryID, server, op string) *DatabaseError {
	if errors.Is(err, context.Canceled) {
		return &DatabaseError{Code: "cancelled", Query: queryID}
	}
	var sqlState *string
	var errNum uint16
	if me, ok := mysqlErr(err); ok {
		if me.Number == 1317 && queryID != "" {
			return &DatabaseError{Code: "cancelled", Query: queryID}
		}
		errNum = me.Number
		if s := strings.TrimRight(string(me.SQLState[:]), "\x00"); s != "" {
			sqlState = &s
		}
	}

	msg := err.Error()
	ctxParts := make([]string, 0, 3)
	if srv := strings.TrimSpace(server); srv != "" {
		ctxParts = append(ctxParts, "server: "+srv)
	}
	if errNum != 0 {
		if sqlState != nil {
			ctxParts = append(ctxParts, "Error "+strconv.Itoa(int(errNum))+" ("+*sqlState+")")
		} else {
			ctxParts = append(ctxParts, "Error "+strconv.Itoa(int(errNum)))
		}
	} else if sqlState != nil {
		ctxParts = append(ctxParts, "SQLSTATE: "+*sqlState)
	}
	if opName := strings.TrimSpace(op); opName != "" {
		ctxParts = append(ctxParts, "op: "+opName)
	}
	if len(ctxParts) > 0 {
		msg += "\n[" + strings.Join(ctxParts, " | ") + "]"
	}
	return &DatabaseError{Code: "query", Message: msg, SQLState: sqlState}
}

func queryError(err error, queryID string) *DatabaseError {
	return queryErrorWithContext(err, queryID, "", "")
}

// canonicalTypeName normalizes go-sql-driver/mysql's DatabaseTypeName().
func canonicalTypeName(dbType string) string {
	u := strings.ToUpper(strings.TrimSpace(dbType))
	if u == "" {
		return "TEXT"
	}
	return u
}

func isBinaryType(dbType string) bool {
	switch canonicalTypeName(dbType) {
	case "BIT", "BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB", "GEOMETRY", "VECTOR":
		return true
	default:
		return false
	}
}

func isIntegerType(dbType string) bool {
	switch canonicalTypeName(dbType) {
	case "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "BIGINT", "YEAR",
		"UNSIGNED TINYINT", "UNSIGNED SMALLINT", "UNSIGNED MEDIUMINT", "UNSIGNED INT", "UNSIGNED BIGINT":
		return true
	default:
		return false
	}
}

func isFloatType(dbType string) bool {
	switch canonicalTypeName(dbType) {
	case "FLOAT", "DOUBLE":
		return true
	default:
		return false
	}
}

type colKind uint8

const (
	colText colKind = iota
	colBinary
	colInt
	colFloat
)

func classifyCol(c *sql.ColumnType) (string, colKind) {
	name := canonicalTypeName(c.DatabaseTypeName())
	switch {
	case isBinaryType(name):
		return name, colBinary
	case isIntegerType(name):
		return name, colInt
	case isFloatType(name):
		return name, colFloat
	default:
		return name, colText
	}
}

func sanitizeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// convertRawBytes maps a MySQL text-protocol cell into a Docklet Value.
// nil raw bytes map to Value{Type: "null"}; binary types preserve exact bytes;
// signed i64 integers map to int while >MaxInt64 unsigned values remain lossless text;
// non-finite floats map to JSON-safe text.
func convertRawBytes(raw []byte, kind colKind) Value {
	if raw == nil {
		return Value{Type: "null"}
	}
	if kind == colBinary {
		cp := make(byteArray, len(raw))
		copy(cp, raw)
		return Value{Type: "bytes", Value: cp}
	}
	if utf8.Valid(raw) {
		s := string(raw)
		switch kind {
		case colInt:
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return Value{Type: "int", Value: n}
			}
		case colFloat:
			if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return Value{Type: "float", Value: f}
			}
		}
		return Value{Type: "text", Value: s}
	}
	return Value{Type: "text", Value: sanitizeUTF8(raw)}
}
