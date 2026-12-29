package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// --- Deterministic PRNG matching Rust property tests ---

type rng struct{ state uint64 }

func (r *rng) nextU64() uint64 {
	x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * 0x2545F4914F6CDD1D
}

func (r *rng) intn(n int) int { return int(r.nextU64() % uint64(n)) }

// --- Minimal real-TCP MySQL v10 mock server for testing auth handshakes ---

type mockServerOpts struct {
	initialPlugin  string // e.g. "mysql_native_password" or "sha256_password"
	switchPlugin   string // if non-empty, send AuthSwitchRequest to this plugin
	expectedPass   string
	enableTLS      bool
	versionString  string
	versionComment string
	degradeMeta    bool // simulate OLAP/compatible engine with missing information_schema views
}

func writeMyPacket(w io.Writer, seq byte, payload []byte) error {
	hdr := [4]byte{
		byte(len(payload)),
		byte(len(payload) >> 8),
		byte(len(payload) >> 16),
		seq,
	}
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readMyPacket(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[3], payload, nil
}

func lenEncBytes(b []byte) []byte {
	var out []byte
	switch {
	case len(b) < 251:
		out = append(out, byte(len(b)))
	case len(b) < 1<<16:
		out = append(out, 0xfc, byte(len(b)), byte(len(b)>>8))
	default:
		out = append(out, 0xfd, byte(len(b)), byte(len(b)>>8), byte(len(b)>>16))
	}
	return append(out, b...)
}

func lenEncStr(s string) []byte { return lenEncBytes([]byte(s)) }

type mockColDef struct {
	name      string
	fieldType byte
	charset   uint16
	flags     uint16
}

func buildColumnDefPacket(c mockColDef) []byte {
	var b []byte
	b = append(b, lenEncStr("def")...)
	b = append(b, lenEncStr("")...) // schema
	b = append(b, lenEncStr("")...) // table
	b = append(b, lenEncStr("")...) // org_table
	b = append(b, lenEncStr(c.name)...)
	b = append(b, lenEncStr(c.name)...)
	b = append(b, 0x0c) // fixed length fields
	b = binary.LittleEndian.AppendUint16(b, c.charset)
	b = binary.LittleEndian.AppendUint32(b, 255) // column length
	b = append(b, c.fieldType)
	b = binary.LittleEndian.AppendUint16(b, c.flags)
	b = append(b, 0, 0, 0) // decimals + filler
	return b
}

func writeTextResultSet(w io.Writer, seq byte, cols []mockColDef, rows [][]*string) error {
	if err := writeMyPacket(w, seq, []byte{byte(len(cols))}); err != nil {
		return err
	}
	seq++
	for _, c := range cols {
		if err := writeMyPacket(w, seq, buildColumnDefPacket(c)); err != nil {
			return err
		}
		seq++
	}
	// EOF packet (server does not advertise CLIENT_DEPRECATE_EOF)
	if err := writeMyPacket(w, seq, []byte{0xfe, 0, 0, 0x02, 0}); err != nil {
		return err
	}
	seq++
	for _, row := range rows {
		var pkt []byte
		for _, cell := range row {
			if cell == nil {
				pkt = append(pkt, 0xfb)
			} else {
				pkt = append(pkt, lenEncStr(*cell)...)
			}
		}
		if err := writeMyPacket(w, seq, pkt); err != nil {
			return err
		}
		seq++
	}
	return writeMyPacket(w, seq, []byte{0xfe, 0, 0, 0x02, 0})
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

func startMockMySQLServer(t *testing.T, opts mockServerOpts) (host string, port int, cleanup func()) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	var tlsCfg *tls.Config
	if opts.enableTLS {
		tlsCfg = selfSignedTLSConfig(t)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ver := opts.versionString
	if ver == "" {
		ver = "8.0.2-PolarDB-X"
	}

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockConn(rawConn, opts, rsaKey, pubPEM, tlsCfg, ver)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func handleMockConn(c net.Conn, opts mockServerOpts, rsaKey *rsa.PrivateKey, pubPEM []byte, tlsCfg *tls.Config, ver string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	seed := []byte("12345678901234567890") // 20-byte scramble
	// Server capabilities: CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_TRANSACTIONS |
	// CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH (+ CLIENT_SSL when TLS enabled)
	capLow := uint16(0x0001 | 0x0200 | 0x2000 | 0x8000)
	if opts.enableTLS {
		capLow |= 0x0800 // CLIENT_SSL
	}
	capHigh := uint16(0x0008) // CLIENT_PLUGIN_AUTH (1 << 19 -> bit 3 of upper 16)

	var hs []byte
	hs = append(hs, 10) // protocol v10
	hs = append(hs, ver...)
	hs = append(hs, 0)
	hs = binary.LittleEndian.AppendUint32(hs, 42) // conn_id
	hs = append(hs, seed[:8]...)
	hs = append(hs, 0)
	hs = binary.LittleEndian.AppendUint16(hs, capLow)
	hs = append(hs, 45) // utf8mb4_general_ci
	hs = binary.LittleEndian.AppendUint16(hs, 0x0002) // SERVER_STATUS_AUTOCOMMIT
	hs = binary.LittleEndian.AppendUint16(hs, capHigh)
	hs = append(hs, 21) // auth_plugin_data_len
	hs = append(hs, make([]byte, 10)...)
	hs = append(hs, seed[8:]...)
	hs = append(hs, 0)
	hs = append(hs, opts.initialPlugin...)
	hs = append(hs, 0)

	if err := writeMyPacket(c, 0, hs); err != nil {
		return
	}

	seq, pkt, err := readMyPacket(c)
	if err != nil {
		return
	}
	usedTLS := false
	// SSLRequest packet is exactly 32 bytes with CLIENT_SSL bit (0x0800) set.
	if len(pkt) == 32 && opts.enableTLS && (binary.LittleEndian.Uint32(pkt[:4])&0x0800) != 0 {
		tlsConn := tls.Server(c, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		c = tlsConn
		usedTLS = true
		seq, pkt, err = readMyPacket(c)
		if err != nil {
			return
		}
	}

	verifyRSAPass := func(cipher []byte, scramble []byte) bool {
		plain, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, rsaKey, cipher, nil)
		if err != nil {
			return false
		}
		for i := range plain {
			plain[i] ^= scramble[i%len(scramble)]
		}
		got := strings.TrimSuffix(string(plain), "\x00")
		return got == opts.expectedPass
	}

	sendErr1045 := func(s byte) {
		var ep []byte
		ep = append(ep, 0xff)
		ep = binary.LittleEndian.AppendUint16(ep, 1045)
		ep = append(ep, '#')
		ep = append(ep, "28000"...)
		ep = append(ep, "Access denied for user"...)
		_ = writeMyPacket(c, s, ep)
	}

	sendOK := func(s byte) error {
		return writeMyPacket(c, s, []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00})
	}

	activePlugin := opts.initialPlugin
	activeSeed := seed
	var clientAuthResp []byte

	if opts.switchPlugin != "" {
		activePlugin = opts.switchPlugin
		activeSeed = []byte("abcdefghijklmnopqrst")
		var sw []byte
		sw = append(sw, 0xfe)
		sw = append(sw, activePlugin...)
		sw = append(sw, 0)
		sw = append(sw, activeSeed...)
		sw = append(sw, 0)
		if err := writeMyPacket(c, seq+1, sw); err != nil {
			return
		}
		seq, clientAuthResp, err = readMyPacket(c)
		if err != nil {
			return
		}
	} else {
		// Extract auth response from HandshakeResponse41:
		// 4 bytes flags + 4 bytes max_pkt + 1 byte charset + 23 bytes reserved = 32 bytes,
		// then NUL-terminated username, then length-encoded auth_response.
		if len(pkt) <= 32 {
			return
		}
		rest := pkt[32:]
		nul := bytes.IndexByte(rest, 0)
		if nul < 0 || nul+1 >= len(rest) {
			return
		}
		rest = rest[nul+1:]
		respLen := int(rest[0])
		if 1+respLen > len(rest) {
			return
		}
		clientAuthResp = rest[1 : 1+respLen]
	}

	switch activePlugin {
	case "sha256_password":
		if usedTLS {
			got := strings.TrimSuffix(string(clientAuthResp), "\x00")
			if got != opts.expectedPass {
				sendErr1045(seq + 1)
				return
			}
			if err := sendOK(seq + 1); err != nil {
				return
			}
		} else {
			if len(clientAuthResp) == 1 && clientAuthResp[0] == 0x01 {
				// Client requested RSA public key; send 0x01 + PEM public key.
				resp := append([]byte{0x01}, pubPEM...)
				if err := writeMyPacket(c, seq+1, resp); err != nil {
					return
				}
				seq, clientAuthResp, err = readMyPacket(c)
				if err != nil {
					return
				}
			}
			if !verifyRSAPass(clientAuthResp, activeSeed) {
				sendErr1045(seq + 1)
				return
			}
			if err := sendOK(seq + 1); err != nil {
				return
			}
		}
	case "caching_sha2_password":
		// Force full auth (0x01 0x04) so we exercise the RSA public key path as well.
		if err := writeMyPacket(c, seq+1, []byte{0x01, 0x04}); err != nil {
			return
		}
		seq, clientAuthResp, err = readMyPacket(c)
		if err != nil {
			return
		}
		if usedTLS {
			got := strings.TrimSuffix(string(clientAuthResp), "\x00")
			if got != opts.expectedPass {
				sendErr1045(seq + 1)
				return
			}
			if err := sendOK(seq + 1); err != nil {
				return
			}
		} else {
			if len(clientAuthResp) != 1 || clientAuthResp[0] != 0x02 {
				sendErr1045(seq + 1)
				return
			}
			resp := append([]byte{0x01}, pubPEM...)
			if err := writeMyPacket(c, seq+1, resp); err != nil {
				return
			}
			seq, clientAuthResp, err = readMyPacket(c)
			if err != nil {
				return
			}
			if !verifyRSAPass(clientAuthResp, activeSeed) {
				sendErr1045(seq + 1)
				return
			}
			if err := sendOK(seq + 1); err != nil {
				return
			}
		}
	default:
		if err := sendOK(seq + 1); err != nil {
			return
		}
	}

	// Command loop: handle COM_PING (0x0e), COM_QUIT (0x01), COM_QUERY (0x03).
	for {
		_, cmdPkt, err := readMyPacket(c)
		if err != nil || len(cmdPkt) == 0 {
			return
		}
		switch cmdPkt[0] {
		case 0x01: // COM_QUIT
			return
		case 0x0e: // COM_PING
			if err := sendOK(1); err != nil {
				return
			}
		case 0x03: // COM_QUERY
			q := strings.TrimSpace(string(cmdPkt[1:]))
			upper := strings.ToUpper(q)
			switch {
			case upper == "SELECT CONNECTION_ID()":
				v := "42"
				_ = writeTextResultSet(c, 1, []mockColDef{{name: "CONNECTION_ID()", fieldType: 0x08, charset: 63}}, [][]*string{{&v}})
			case upper == "SELECT VERSION()":
				v := ver
				_ = writeTextResultSet(c, 1, []mockColDef{{name: "VERSION()", fieldType: 0xfd, charset: 45}}, [][]*string{{&v}})
			case upper == "SELECT @@VERSION_COMMENT":
				if opts.versionComment != "" {
					v := opts.versionComment
					_ = writeTextResultSet(c, 1, []mockColDef{{name: "@@version_comment", fieldType: 0xfd, charset: 45}}, [][]*string{{&v}})
				} else {
					var ep []byte
					ep = append(ep, 0xff)
					ep = binary.LittleEndian.AppendUint16(ep, 1193)
					ep = append(ep, '#')
					ep = append(ep, "HY000"...)
					ep = append(ep, "Unknown system variable 'version_comment'"...)
					_ = writeMyPacket(c, 1, ep)
				}
			case opts.degradeMeta && strings.Contains(upper, "INFORMATION_SCHEMA.SCHEMATA"):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1109)
				ep = append(ep, '#')
				ep = append(ep, "42S02"...)
				ep = append(ep, "Unknown table 'SCHEMATA' in information_schema"...)
				_ = writeMyPacket(c, 1, ep)
			case opts.degradeMeta && upper == "SHOW DATABASES":
				sysDB, appDB, obDB := "information_schema", "analytics_db", "oceanbase"
				_ = writeTextResultSet(c, 1, []mockColDef{{name: "Database", fieldType: 0xfd, charset: 45}}, [][]*string{{&sysDB}, {&appDB}, {&obDB}})
			case opts.degradeMeta && strings.Contains(upper, "INFORMATION_SCHEMA.KEY_COLUMN_USAGE"):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1105)
				ep = append(ep, '#')
				ep = append(ep, "HY000"...)
				ep = append(ep, "KEY_COLUMN_USAGE unsupported"...)
				_ = writeMyPacket(c, 1, ep)
			case opts.degradeMeta && strings.Contains(upper, "INFORMATION_SCHEMA.COLUMNS"):
				cName, cType, cNull, cPK := "id", "bigint(20)", "NO", "1"
				_ = writeTextResultSet(c, 1, []mockColDef{
					{name: "COLUMN_NAME", fieldType: 0xfd, charset: 45},
					{name: "COLUMN_TYPE", fieldType: 0xfd, charset: 45},
					{name: "IS_NULLABLE", fieldType: 0xfd, charset: 45},
					{name: "IS_PK", fieldType: 0x08, charset: 63},
					{name: "COLUMN_DEFAULT", fieldType: 0xfd, charset: 45},
					{name: "COLUMN_COMMENT", fieldType: 0xfd, charset: 45},
				}, [][]*string{{&cName, &cType, &cNull, &cPK, nil, nil}})
			case opts.degradeMeta && strings.Contains(upper, "CREATE_OPTIONS"):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1054)
				ep = append(ep, '#')
				ep = append(ep, "42S22"...)
				ep = append(ep, "Unknown column 'CREATE_OPTIONS'"...)
				_ = writeMyPacket(c, 1, ep)
			case opts.degradeMeta && strings.Contains(upper, "INFORMATION_SCHEMA.TABLES"):
				tt, cmt := "BASE TABLE", "olap table"
				_ = writeTextResultSet(c, 1, []mockColDef{
					{name: "TABLE_TYPE", fieldType: 0xfd, charset: 45},
					{name: "TABLE_COMMENT", fieldType: 0xfd, charset: 45},
				}, [][]*string{{&tt, &cmt}})
			case opts.degradeMeta && (strings.Contains(upper, "STATISTICS") || strings.Contains(upper, "TABLE_CONSTRAINTS") || strings.Contains(upper, "REFERENTIAL_CONSTRAINTS") || strings.Contains(upper, "TRIGGERS")):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1105)
				ep = append(ep, '#')
				ep = append(ep, "HY000"...)
				ep = append(ep, "catalog table unsupported"...)
				_ = writeMyPacket(c, 1, ep)
			case opts.degradeMeta && strings.HasPrefix(upper, "SHOW CREATE TABLE"):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1347)
				ep = append(ep, '#')
				ep = append(ep, "HY000"...)
				ep = append(ep, "'analytics_db.v_sales' is not BASE TABLE"...)
				_ = writeMyPacket(c, 1, ep)
			case opts.degradeMeta && strings.HasPrefix(upper, "SHOW CREATE VIEW"):
				vName, vDDL := "v_sales", "CREATE VIEW `v_sales` AS SELECT 1"
				_ = writeTextResultSet(c, 1, []mockColDef{
					{name: "View", fieldType: 0xfd, charset: 45},
					{name: "Create View", fieldType: 0xfd, charset: 45},
				}, [][]*string{{&vName, &vDDL}})
			case strings.Contains(upper, "FAIL_WITH_CTX"):
				var ep []byte
				ep = append(ep, 0xff)
				ep = binary.LittleEndian.AppendUint16(ep, 1105)
				ep = append(ep, '#')
				ep = append(ep, "HY000"...)
				ep = append(ep, "syntax not supported on distributed node"...)
				_ = writeMyPacket(c, 1, ep)
			case strings.HasPrefix(upper, "SELECT"):
				iVal := "-123"
				uBig := "18446744073709551615"
				fVal := "3.25"
				sVal := "你好"
				emptyStr := ""
				binVal := string([]byte{0xde, 0xad, 0xbe, 0xef})
				cols := []mockColDef{
					{name: "id", fieldType: 0x08, charset: 63},              // BIGINT
					{name: "big_u", fieldType: 0x08, charset: 63, flags: 32}, // UNSIGNED BIGINT
					{name: "score", fieldType: 0x05, charset: 63},            // DOUBLE
					{name: "name", fieldType: 0xfd, charset: 45},             // VARCHAR
					{name: "empty_s", fieldType: 0xfd, charset: 45},          // VARCHAR ""
					{name: "null_s", fieldType: 0xfd, charset: 45},           // VARCHAR NULL
					{name: "raw", fieldType: 0xfd, charset: 63},              // VARBINARY
				}
				_ = writeTextResultSet(c, 1, cols, [][]*string{{&iVal, &uBig, &fVal, &sVal, &emptyStr, nil, &binVal}})
			default:
				_ = sendOK(1)
			}
		default:
			_ = sendOK(1)
		}
	}
}

func strPtr(s string) *string { return &s }

// --- Real-TCP End-to-End Authentication Tests ---

func TestConnectSha256PasswordAuthSwitchPlainTCP(t *testing.T) {
	// Reproduces PolarDB-X CN: initial greeting advertises mysql_native_password,
	// then server sends AuthSwitchRequest("sha256_password") over plain TCP.
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "mysql_native_password",
		switchPlugin:  "sha256_password",
		expectedPass:  "p0lar#DB_secret!",
		enableTLS:     false,
		versionString: "8.0.2-PolarDB-X",
	})
	defer cleanup()

	d := NewMysqlDriver()
	summary, err := d.Connect(ConnectionConfig{
		Kind: "mysql", Host: host, Port: port, User: "dsaj_dba", SSLMode: "disable",
	}, strPtr("p0lar#DB_secret!"))
	if err != nil {
		t.Fatalf("sha256_password AuthSwitch plain TCP failed: %v", err)
	}
	if summary.ServerVersion == nil || *summary.ServerVersion != "MySQL 8.0.2-PolarDB-X" {
		t.Fatalf("unexpected serverVersion: %v", summary.ServerVersion)
	}

	res, err := d.ExecuteQuery(summary.ID, QueryRequest{QueryID: "q1", SQL: "SELECT 1", MaxRows: 100})
	if err != nil {
		t.Fatalf("ExecuteQuery failed: %v", err)
	}
	if len(res.Columns) != 7 || len(res.Rows) != 1 {
		t.Fatalf("unexpected shape: cols=%d rows=%d", len(res.Columns), len(res.Rows))
	}
	row := res.Rows[0]
	if row[0] != (Value{Type: "int", Value: int64(-123)}) {
		t.Fatalf("col 0 mismatch: %#v", row[0])
	}
	if row[1] != (Value{Type: "text", Value: "18446744073709551615"}) {
		t.Fatalf("col 1 unsigned > MaxInt64 must stay lossless text: %#v", row[1])
	}
	if row[2] != (Value{Type: "float", Value: 3.25}) {
		t.Fatalf("col 2 mismatch: %#v", row[2])
	}
	if row[3] != (Value{Type: "text", Value: "你好"}) {
		t.Fatalf("col 3 mismatch: %#v", row[3])
	}
	if row[4] != (Value{Type: "text", Value: ""}) {
		t.Fatalf("col 4 empty string must not become null: %#v", row[4])
	}
	if row[5] != (Value{Type: "null"}) {
		t.Fatalf("col 5 null mismatch: %#v", row[5])
	}
	if res.Columns[6].DataType != "VARBINARY" || row[6].Type != "bytes" || !bytes.Equal(row[6].Value.(byteArray), []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("col 6 binary mismatch: col=%#v val=%#v", res.Columns[6], row[6])
	}

	if err := d.Disconnect(summary.ID); err != nil {
		t.Fatalf("Disconnect failed: %v", err)
	}
}

func TestConnectSha256PasswordInitialGreetingPlainTCP(t *testing.T) {
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "sha256_password",
		expectedPass:  "direct_sha256_pass",
		enableTLS:     false,
	})
	defer cleanup()

	d := NewMysqlDriver()
	summary, err := d.TestConnection(ConnectionConfig{
		Kind: "mysql", Host: host, Port: port, User: "admin", SSLMode: "",
	}, strPtr("direct_sha256_pass"))
	if err != nil {
		t.Fatalf("direct sha256_password plain TCP failed: %v", err)
	}
	if summary.ID != "test" {
		t.Fatalf("expected test summary id, got %q", summary.ID)
	}
}

func TestConnectSha256PasswordOverTLS(t *testing.T) {
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "mysql_native_password",
		switchPlugin:  "sha256_password",
		expectedPass:  "tls_secret_pass",
		enableTLS:     true,
	})
	defer cleanup()

	d := NewMysqlDriver()
	for _, mode := range []string{"require", "prefer"} {
		if _, err := d.TestConnection(ConnectionConfig{
			Kind: "mysql", Host: host, Port: port, User: "dsaj_dba", SSLMode: mode,
		}, strPtr("tls_secret_pass")); err != nil {
			t.Fatalf("sha256_password over TLS (%s) failed: %v", mode, err)
		}
	}
}

func TestConnectSha256PasswordAuthFailure(t *testing.T) {
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "mysql_native_password",
		switchPlugin:  "sha256_password",
		expectedPass:  "right_pass",
		enableTLS:     true,
	})
	defer cleanup()

	d := NewMysqlDriver()
	_, err := d.Connect(ConnectionConfig{
		Kind: "mysql", Host: host, Port: port, User: "dsaj_dba", SSLMode: "prefer",
	}, strPtr("wrong_pass"))
	de, ok := err.(*DatabaseError)
	if !ok || de.Code != "authenticationFailed" {
		t.Fatalf("expected authenticationFailed, got %#v", err)
	}
}

func TestConnectCachingSha2PasswordFullAuthPlainTCP(t *testing.T) {
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "mysql_native_password",
		switchPlugin:  "caching_sha2_password",
		expectedPass:  "caching_sha2_pass",
		enableTLS:     false,
	})
	defer cleanup()

	d := NewMysqlDriver()
	if _, err := d.TestConnection(ConnectionConfig{
		Kind: "mysql", Host: host, Port: port, User: "dsaj_dba", SSLMode: "disable",
	}, strPtr("caching_sha2_pass")); err != nil {
		t.Fatalf("caching_sha2_password RSA full auth failed: %v", err)
	}
}

// --- Ported Property Tests ---

func TestPropMysqlClassifierBlocksExecCommentsAndSmuggling(t *testing.T) {
	r := rng{0x37500001}
	prefixes := []string{"", "\uFEFF", "-- c\n", "# hash\n", "/* note */ "}
	dmls := []string{"DROP TABLE t", "DELETE FROM t", "INSERT INTO t VALUES (1)", "UPDATE t SET a = 1"}
	for range 150 {
		p := prefixes[r.intn(len(prefixes))]
		dml := dmls[r.intn(len(dmls))]
		if isReadSQL(fmt.Sprintf("%s/*!50000 %s */ SELECT 1", p, dml)) {
			t.Fatal("executable comment must not be read SQL")
		}
		if isReadSQL(fmt.Sprintf("%sSELECT 1; %s", p, dml)) {
			t.Fatal("multi-statement smuggling must not be read SQL")
		}
		if isReadSQL(fmt.Sprintf("%sWITH x AS (%s) SELECT * FROM x", p, dml)) {
			t.Fatal("modifying CTE must not be read SQL")
		}
		if isReadSQL(fmt.Sprintf("%sEXPLAIN ANALYZE SELECT 1", p)) {
			t.Fatal("EXPLAIN ANALYZE must not be read SQL")
		}
		if !returnsRows(fmt.Sprintf("%sEXPLAIN ANALYZE SELECT 1", p)) {
			t.Fatal("EXPLAIN ANALYZE must still use QueryContext to return plan rows")
		}
		if isReadSQL(fmt.Sprintf("%sSELECT * INTO OUTFILE '/tmp/x' FROM t", p)) {
			t.Fatal("SELECT INTO OUTFILE must not be read SQL")
		}
		if isReadSQL(fmt.Sprintf("%sSELECT * FROM t FOR UPDATE", p)) {
			t.Fatal("FOR UPDATE must not be read SQL")
		}
		if isReadSQL(fmt.Sprintf("%sSELECT * FROM t FOR SHARE", p)) {
			t.Fatal("FOR SHARE must not be read SQL")
		}
		if !isReadSQL(fmt.Sprintf("%sSELECT '%s; /*!50000 x */' FROM t", p, dml)) {
			t.Fatal("quoted string literal must stay read SQL")
		}
		if !isReadSQL(fmt.Sprintf("%sSHOW TABLES", p)) || !isReadSQL(fmt.Sprintf("%sDESCRIBE users", p)) {
			t.Fatal("SHOW/DESCRIBE must be read SQL")
		}
		if transactionControl(fmt.Sprintf("%sROLLBACK\tTO\tsp1", p)) != "" {
			t.Fatal("ROLLBACK TO savepoint must not end session transaction")
		}
		if transactionControl(fmt.Sprintf("%sCOMMIT; %s", p, dml)) != "" {
			t.Fatal("chained COMMIT must not match transactionControl")
		}
		if transactionControl(fmt.Sprintf("%sCOMMIT WORK;", p)) != "commit" {
			t.Fatal("COMMIT WORK must match commit")
		}
		if !isImplicitCommit(fmt.Sprintf("%sALTER TABLE t ADD c INT", p)) || !isImplicitCommit(fmt.Sprintf("%sCREATE TABLE t (a INT)", p)) {
			t.Fatal("DDL must be implicit commit")
		}
		if isImplicitCommit(fmt.Sprintf("%sINSERT INTO t VALUES (1)", p)) {
			t.Fatal("INSERT must not be implicit commit")
		}
	}
}

func TestPropMysqlBinaryClassificationAndTypeNames(t *testing.T) {
	for _, bin := range []string{"BIT", "BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB", "GEOMETRY", "VECTOR"} {
		if !isBinaryType(bin) {
			t.Fatalf("%s must be binary", bin)
		}
	}
	for _, txt := range []string{"CHAR", "VARCHAR", "TINYTEXT", "TEXT", "MEDIUMTEXT", "LONGTEXT", "JSON", "DECIMAL", "DATETIME", ""} {
		if isBinaryType(txt) {
			t.Fatalf("%s must not be binary", txt)
		}
	}
	if canonicalTypeName("") != "TEXT" {
		t.Fatal("empty type name must normalize to TEXT")
	}
}

func TestPropMysqlConvertRawBytesRoundtripAndNonFiniteSafety(t *testing.T) {
	r := rng{0x37500002}
	for range 200 {
		n := int64(r.nextU64())
		if got := convertRawBytes([]byte(strconv.FormatInt(n, 10)), colInt); got != (Value{Type: "int", Value: n}) {
			t.Fatalf("i64 roundtrip failed: %#v", got)
		}
		bigU := uint64(math.MaxInt64) + 1 + (r.nextU64() % 1_000_000)
		bigStr := strconv.FormatUint(bigU, 10)
		if got := convertRawBytes([]byte(bigStr), colInt); got != (Value{Type: "text", Value: bigStr}) {
			t.Fatalf("u64 > MaxInt64 must remain text: %#v", got)
		}
		ln := r.intn(64)
		raw := make([]byte, ln)
		for i := range raw {
			raw[i] = byte(r.nextU64())
		}
		binVal := convertRawBytes(raw, colBinary)
		if binVal.Type != "bytes" || !bytes.Equal(binVal.Value.(byteArray), raw) {
			t.Fatalf("binary bytes corrupted: %#v", binVal)
		}
		txtVal := convertRawBytes(raw, colText)
		if txtVal.Type != "text" || !utf8.ValidString(txtVal.Value.(string)) {
			t.Fatalf("invalid UTF-8 must sanitize cleanly: %#v", txtVal)
		}
	}
	for _, s := range []string{"NaN", "inf", "-inf", "Infinity", "-Infinity"} {
		if got := convertRawBytes([]byte(s), colFloat); got != (Value{Type: "text", Value: s}) {
			t.Fatalf("non-finite float %s must become text, got %#v", s, got)
		}
	}
	if got := convertRawBytes(nil, colInt); got != (Value{Type: "null"}) {
		t.Fatalf("nil raw bytes must be null, got %#v", got)
	}
	if got := convertRawBytes([]byte{}, colText); got != (Value{Type: "text", Value: ""}) {
		t.Fatalf("empty non-nil raw bytes must be empty text, got %#v", got)
	}
}

func TestPropMysqlQuoteIdentAndSplitForeignKeys(t *testing.T) {
	r := rng{0x37500003}
	alphabet := []byte{'a', 'b', '`', ' ', '1', '_'}
	for range 100 {
		buf := make([]byte, 1+r.intn(16))
		for i := range buf {
			buf[i] = alphabet[r.intn(len(alphabet))]
		}
		raw := string(buf)
		q := quoteIdent(raw)
		if !strings.HasPrefix(q, "`") || !strings.HasSuffix(q, "`") {
			t.Fatalf("missing backticks: %s", q)
		}
		inner := q[1 : len(q)-1]
		if strings.ReplaceAll(inner, "``", "`") != raw {
			t.Fatalf("quoteIdent roundtrip failed for %q -> %q", raw, q)
		}
	}

	for fkCount := 0; fkCount <= 4; fkCount++ {
		lines := []string{
			"CREATE TABLE `orders` (",
			"  `id` bigint NOT NULL,",
			"  PRIMARY KEY (`id`),",
		}
		for i := range fkCount {
			comma := ""
			if i+1 < fkCount {
				comma = ","
			}
			lines = append(lines, fmt.Sprintf("  CONSTRAINT `fk_%d` FOREIGN KEY (`u_%d`) REFERENCES `users` (`id`)%s", i, i, comma))
		}
		if fkCount == 0 {
			lines[2] = "  PRIMARY KEY (`id`)"
		}
		lines = append(lines, ") ENGINE=InnoDB")
		exp := splitMysqlForeignKeys("app", "orders", strings.Join(lines, "\n"))
		if strings.Contains(exp.DDL, "FOREIGN KEY") {
			t.Fatalf("FK leaked into table DDL: %s", exp.DDL)
		}
		if strings.Contains(exp.DDL, ",\n)") {
			t.Fatalf("dangling comma before closing paren: %s", exp.DDL)
		}
		if !strings.HasSuffix(exp.DDL, ";") {
			t.Fatalf("DDL must end with semicolon: %s", exp.DDL)
		}
		fkLines := 0
		for _, l := range strings.Split(exp.ForeignKeys, "\n") {
			if strings.TrimSpace(l) != "" {
				fkLines++
			}
		}
		if fkLines != fkCount {
			t.Fatalf("expected %d FK statements, got %d", fkCount, fkLines)
		}
	}
}

// --- Protocol Contract & Manifest Consistency Tests ---

func TestManifestMatchesConstants(t *testing.T) {
	data, err := os.ReadFile("manifest.json")
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var m struct {
		ID         string `json:"id"`
		Kind       string `json:"kind"`
		Version    string `json:"version"`
		APIVersion string `json:"apiVersion"`
		Executable string `json:"executable"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("parse manifest.json: %v", err)
	}
	if m.ID != "mysql" || m.Kind != "mysql" || m.Executable != "docklet-driver-mysql" {
		t.Fatalf("unexpected manifest identity: %+v", m)
	}
	if m.Version != DriverVersion {
		t.Fatalf("manifest version %q != DriverVersion %q", m.Version, DriverVersion)
	}
	if m.APIVersion != APIVersion {
		t.Fatalf("manifest apiVersion %q != APIVersion %q", m.APIVersion, APIVersion)
	}
}

func TestNDJSONProtocolContractAndMockRoundtrip(t *testing.T) {
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin: "mysql_native_password",
		switchPlugin:  "sha256_password",
		expectedPass:  "ndjson_pass",
		enableTLS:     false,
	})
	defer cleanup()

	var in bytes.Buffer
	fmt.Fprintln(&in, `{"id":1,"op":"hello"}`)
	fmt.Fprintln(&in, `{"id":2,"op":"check"}`)
	fmt.Fprintln(&in, `{"id":3,"op":"disconnect","connection":"missing"}`)
	fmt.Fprintln(&in, `{"id":4,"op":"cancelQuery","connection":"missing","query":"q1"}`)
	fmt.Fprintln(&in, `{"id":5,"op":"executeQuery","connection":"missing","request":{"queryId":"q1","sql":"DELETE FROM t","maxRows":10,"allowMutation":false}}`)
	fmt.Fprintln(&in, `{"id":6,"op":"unknownOp"}`)
	fmt.Fprintf(&in, `{"id":7,"op":"testConnection","config":{"kind":"mysql","host":%q,"port":%d,"user":"dsaj_dba"},"password":"ndjson_pass"}`+"\n", host, port)

	var out bytes.Buffer
	if err := Serve(NewMysqlDriver(), DriverVersion, &in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	replies := map[uint64]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid reply JSON %q: %v", line, err)
		}
		id := uint64(m["id"].(float64))
		replies[id] = m
	}

	hello := replies[1]["ok"].(map[string]any)
	if hello["kind"] != "mysql" || hello["apiVersion"] != APIVersion || hello["driverVersion"] != DriverVersion {
		t.Fatalf("unexpected hello: %#v", hello)
	}
	if _, ok := replies[2]["ok"].(string); !ok {
		t.Fatalf("check reply must be string: %#v", replies[2])
	}
	if replies[3]["error"].(map[string]any)["code"] != "unknownConnection" {
		t.Fatalf("expected unknownConnection: %#v", replies[3])
	}
	if replies[4]["error"].(map[string]any)["code"] != "unknownQuery" {
		t.Fatalf("expected unknownQuery: %#v", replies[4])
	}
	if replies[5]["error"].(map[string]any)["code"] != "mutationNotConfirmed" {
		t.Fatalf("expected mutationNotConfirmed: %#v", replies[5])
	}
	if replies[6]["error"].(map[string]any)["code"] != "unsupported" {
		t.Fatalf("expected unsupported: %#v", replies[6])
	}
	tcOK, ok := replies[7]["ok"].(map[string]any)
	if !ok || tcOK["kind"] != "mysql" {
		t.Fatalf("NDJSON testConnection over sha256_password failed: %#v", replies[7])
	}
}

func TestFormatMysqlServerVersionAndCompatDegradation(t *testing.T) {
	// 1. Version formatting across MySQL and MySQL-protocol derivatives
	cases := []struct {
		ver, cmt, want string
	}{
		{"8.0.36", "MySQL Community Server - GPL", "MySQL 8.0.36"},
		{"8.0.2-PolarDB-X", "", "MySQL 8.0.2-PolarDB-X"},
		{"5.7.25", "OceanBase 4.2.1.0", "OceanBase 4.2.1.0 (MySQL 5.7.25)"},
		{"5.7.25", "Apache Doris version 2.1.4", "Apache Doris version 2.1.4 (MySQL 5.7.25)"},
		{"8.0.11-TiDB-v7.5.1", "TiDB Server", "MySQL 8.0.11-TiDB-v7.5.1"},
	}
	for _, tc := range cases {
		if got := formatMysqlServerVersion(tc.ver, tc.cmt); got != tc.want {
			t.Fatalf("formatMysqlServerVersion(%q, %q) = %q, want %q", tc.ver, tc.cmt, got, tc.want)
		}
	}

	// 2. Real-TCP mock server simulating a MySQL-compatible derivative (OceanBase / Doris)
	host, port, cleanup := startMockMySQLServer(t, mockServerOpts{
		initialPlugin:  "mysql_native_password",
		expectedPass:   "compat_pass",
		versionString:  "5.7.25",
		versionComment: "OceanBase 4.2.1.0",
		degradeMeta:    true,
	})
	defer cleanup()

	d := NewMysqlDriver()
	summary, err := d.Connect(ConnectionConfig{
		Kind: "mysql", Host: host, Port: port, User: "root@sys", SSLMode: "disable",
	}, strPtr("compat_pass"))
	if err != nil {
		t.Fatalf("connect failed: %v", err)
	}
	defer d.Disconnect(summary.ID)

	if summary.ServerVersion == nil || *summary.ServerVersion != "OceanBase 4.2.1.0 (MySQL 5.7.25)" {
		t.Fatalf("unexpected serverVersion: %v", summary.ServerVersion)
	}

	// Query error must include server identity, MySQL error number, and SQLSTATE
	_, err = d.ExecuteQuery(summary.ID, QueryRequest{QueryID: "q-err", SQL: "SELECT FAIL_WITH_CTX", MaxRows: 10})
	if err == nil {
		t.Fatal("expected query error")
	}
	dbErr, ok := err.(*DatabaseError)
	if !ok {
		t.Fatalf("expected *DatabaseError, got %T", err)
	}
	if !strings.Contains(dbErr.Message, "server: OceanBase 4.2.1.0 (MySQL 5.7.25)") || !strings.Contains(dbErr.Message, "Error 1105 (HY000)") {
		t.Fatalf("error message missing server/code diagnostic context: %q", dbErr.Message)
	}

	// ListSchemas degrades to SHOW DATABASES and filters system schemas
	schemas, err := d.ListSchemas(summary.ID)
	if err != nil {
		t.Fatalf("ListSchemas fallback failed: %v", err)
	}
	if len(schemas) != 1 || schemas[0].Name != "analytics_db" {
		t.Fatalf("unexpected schemas: %+v", schemas)
	}

	// DescribeTable degrades cleanly when KEY_COLUMN_USAGE fails
	desc, err := d.DescribeTable(summary.ID, "analytics_db", "sales")
	if err != nil {
		t.Fatalf("DescribeTable fallback failed: %v", err)
	}
	if len(desc.Columns) != 1 || desc.Columns[0].Name != "id" || !desc.Columns[0].PrimaryKey {
		t.Fatalf("unexpected columns: %+v", desc.Columns)
	}

	// DescribeDetails degrades cleanly when CREATE_OPTIONS / STATISTICS / TABLE_CONSTRAINTS are absent
	details, err := d.DescribeDetails(summary.ID, "analytics_db", "sales")
	if err != nil {
		t.Fatalf("DescribeDetails fallback failed: %v", err)
	}
	if details.Comment == nil || *details.Comment != "olap table" {
		t.Fatalf("unexpected details comment: %+v", details.Comment)
	}

	// ObjectDDL falls back to SHOW CREATE VIEW when SHOW CREATE TABLE fails on a view
	ddl, err := d.ObjectDDL(summary.ID, "analytics_db", "v_sales")
	if err != nil {
		t.Fatalf("ObjectDDL view fallback failed: %v", err)
	}
	if !strings.Contains(ddl, "CREATE VIEW `v_sales`") {
		t.Fatalf("unexpected view DDL: %q", ddl)
	}
}
