// Pure-Go MySQL / MariaDB / PolarDB driver backed by github.com/go-sql-driver/mysql
// (zero CGo / zero libmysqlclient; supports mysql_native_password, caching_sha2_password,
// and sha256_password over both TLS and RSA public-key exchange).
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysql "github.com/go-sql-driver/mysql"
)

const connectTimeout = 15 * time.Second

type session struct {
	db            *sql.DB
	conn          *sql.Conn
	cfg           *mysql.Config
	connID        uint64
	serverInfo    string
	opMu          sync.Mutex
	autoCommit    atomic.Bool
	inTx          atomic.Bool
	runningOnWire atomic.Bool
}

type activeQuery struct {
	session *session
	cancel  context.CancelFunc
}

type queryKey struct{ connection, query string }

type MysqlDriver struct {
	lock     sync.Mutex
	sessions map[string]*session
	running  map[queryKey]activeQuery
	next     atomic.Uint64
}

func NewMysqlDriver() *MysqlDriver {
	return &MysqlDriver{
		sessions: map[string]*session{},
		running:  map[queryKey]activeQuery{},
	}
}

func buildMysqlConfig(config ConnectionConfig, password *string) (*mysql.Config, error) {
	if config.Kind != "mysql" {
		return nil, invalidConfig(fmt.Sprintf("expected a mysql config, got %s", config.Kind))
	}
	host := strings.TrimSpace(config.Host)
	if host == "" {
		return nil, invalidConfig("host is required")
	}
	if config.Port <= 0 || config.Port > 65535 {
		return nil, invalidConfig("port is required")
	}
	user := strings.TrimSpace(config.User)
	if user == "" {
		return nil, invalidConfig("user is required")
	}
	if config.SSLMode != "" && config.SSLMode != "disable" && config.SSLMode != "prefer" && config.SSLMode != "require" {
		return nil, invalidConfig("unsupported sslMode: " + config.SSLMode)
	}

	cfg := mysql.NewConfig()
	cfg.User = user
	if password != nil {
		cfg.Passwd = *password
	}
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(host, strconv.Itoa(config.Port))
	if config.Database != nil {
		if db := strings.TrimSpace(*config.Database); db != "" {
			cfg.DBName = db
		}
	}
	cfg.Timeout = connectTimeout
	cfg.AllowNativePasswords = true
	cfg.AllowOldPasswords = true
	cfg.AllowCleartextPasswords = config.SSLMode == "require"
	cfg.InterpolateParams = true
	cfg.ParseTime = false
	cfg.CheckConnLiveness = true

	switch config.SSLMode {
	case "", "disable":
		cfg.TLS = nil
		cfg.AllowFallbackToPlaintext = false
	case "require":
		cfg.TLS = &tls.Config{InsecureSkipVerify: true}
		cfg.AllowFallbackToPlaintext = false
	case "prefer":
		cfg.TLS = &tls.Config{InsecureSkipVerify: true}
		cfg.AllowFallbackToPlaintext = true
	}
	return cfg, nil
}

func dialOnce(config ConnectionConfig, password *string) (*session, error) {
	cfg, err := buildMysqlConfig(config, password)
	if err != nil {
		return nil, err
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, connectError(err)
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err == nil {
		err = conn.PingContext(ctx)
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		_ = db.Close()
		return nil, connectError(err)
	}

	s := &session{
		db:   db,
		conn: conn,
		cfg:  cfg.Clone(),
	}
	s.autoCommit.Store(true)

	var cid sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT CONNECTION_ID()").Scan(&cid); err == nil && cid.Valid && cid.Int64 > 0 {
		s.connID = uint64(cid.Int64)
	}
	s.probeServerInfo(ctx)
	return s, nil
}

// formatMysqlServerVersion combines VERSION() and @@version_comment into a concise identity
// string that surfaces MySQL-protocol derivatives (OceanBase, PolarDB-X, TiDB, Doris, StarRocks,
// MariaDB, SingleStore) while preserving "MySQL <ver>" for standard MySQL servers.
func formatMysqlServerVersion(version, comment string) string {
	ver := strings.TrimSpace(version)
	cmt := strings.TrimSpace(comment)
	if ver == "" {
		return cmt
	}
	if cmt != "" {
		lcVer := strings.ToLower(ver)
		lcCmt := strings.ToLower(cmt)
		isGeneric := strings.HasPrefix(lcCmt, "mysql community") ||
			strings.HasPrefix(lcCmt, "mysql enterprise") ||
			strings.HasPrefix(lcCmt, "source distribution") ||
			strings.HasPrefix(lcCmt, "homebrew") ||
			strings.HasPrefix(lcCmt, "(ubuntu)") ||
			strings.HasPrefix(lcCmt, "(debian)")
		if !isGeneric && !strings.Contains(lcVer, lcCmt) && !strings.Contains(lcCmt, lcVer) {
			// Check whether comment carries a recognizable derivative name not already in version
			for _, brand := range []string{"polardb", "oceanbase", "tidb", "doris", "starrocks", "mariadb", "singlestore", "clickhouse", "vitess", "percona"} {
				if strings.Contains(lcCmt, brand) && !strings.Contains(lcVer, brand) {
					return fmt.Sprintf("%s (MySQL %s)", cmt, ver)
				}
			}
		}
	}
	return "MySQL " + ver
}

func (s *session) probeServerInfo(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var ver sql.NullString
	if err := s.conn.QueryRowContext(pctx, "SELECT VERSION()").Scan(&ver); err != nil || !ver.Valid || strings.TrimSpace(ver.String) == "" {
		return
	}
	var cmt sql.NullString
	_ = s.conn.QueryRowContext(pctx, "SELECT @@version_comment").Scan(&cmt)
	s.serverInfo = formatMysqlServerVersion(ver.String, cmt.String)
}

func (s *session) serverVersion() *string {
	if s.serverInfo != "" {
		v := s.serverInfo
		return &v
	}
	return nil
}

func (s *session) queryErr(err error, queryID, op string) *DatabaseError {
	return queryErrorWithContext(err, queryID, s.serverInfo, op)
}

func openSession(config ConnectionConfig, password *string) (*session, error) {
	s, err := dialOnce(config, password)
	if err != nil && config.SSLMode == "prefer" {
		// Fall back to plain TCP if the server advertised CLIENT_SSL but TLS handshake failed
		// (never swallow authentication or config errors).
		if e, ok := err.(*DatabaseError); !ok || (e.Code != "authenticationFailed" && e.Code != "invalidConfig") {
			plain := config
			plain.SSLMode = "disable"
			if fb, ferr := dialOnce(plain, password); ferr == nil {
				return fb, nil
			}
		}
	}
	return s, err
}

func (s *session) beginIfNeeded(ctx context.Context) error {
	if !s.autoCommit.Load() && !s.inTx.Load() {
		if _, err := s.conn.ExecContext(ctx, "START TRANSACTION"); err != nil {
			return s.queryErr(err, "", "begin_tx")
		}
		s.inTx.Store(true)
	}
	return nil
}

func (s *session) endTx(ctx context.Context, commit bool) error {
	if !s.inTx.Load() {
		return nil
	}
	stmt := "ROLLBACK"
	op := "rollback"
	if commit {
		stmt = "COMMIT"
		op = "commit"
	}
	if _, err := s.conn.ExecContext(ctx, stmt); err != nil {
		return s.queryErr(err, "", op)
	}
	s.inTx.Store(false)
	return nil
}

func (s *session) close() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.endTx(ctx, false)
	_ = s.conn.Close()
	return s.db.Close()
}

func (s *session) killQuery() error {
	if s.connID == 0 || s.cfg == nil {
		return fmt.Errorf("connection id unavailable")
	}
	killerCfg := s.cfg.Clone()
	killerCfg.Timeout = 5 * time.Second
	connector, err := mysql.NewConnector(killerCfg)
	if err != nil {
		return err
	}
	db := sql.OpenDB(connector)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = db.ExecContext(ctx, fmt.Sprintf("KILL QUERY %d", s.connID))
	return err
}

func (d *MysqlDriver) session(id string) (*session, error) {
	d.lock.Lock()
	defer d.lock.Unlock()
	s, ok := d.sessions[id]
	if !ok {
		return nil, &DatabaseError{Code: "unknownConnection", Connection: id}
	}
	return s, nil
}

func (d *MysqlDriver) Check() (string, error) {
	return "纯 Go 实现（go-sql-driver/mysql），无需安装 libmysqlclient，支持 sha256_password / caching_sha2_password", nil
}

func (d *MysqlDriver) Connect(config ConnectionConfig, password *string) (ConnectionSummary, error) {
	s, err := openSession(config, password)
	if err != nil {
		return ConnectionSummary{}, err
	}
	ver := s.serverVersion()
	id := fmt.Sprintf("mysql-%d", d.next.Add(1))
	d.lock.Lock()
	d.sessions[id] = s
	d.lock.Unlock()
	return ConnectionSummary{ID: id, Kind: "mysql", ServerVersion: ver}, nil
}

func (d *MysqlDriver) TestConnection(config ConnectionConfig, password *string) (ConnectionSummary, error) {
	s, err := openSession(config, password)
	if err != nil {
		return ConnectionSummary{}, err
	}
	ver := s.serverVersion()
	_ = s.close()
	return ConnectionSummary{ID: "test", Kind: "mysql", ServerVersion: ver}, nil
}

func (d *MysqlDriver) Disconnect(id string) error {
	d.lock.Lock()
	s, ok := d.sessions[id]
	if ok {
		delete(d.sessions, id)
	}
	d.lock.Unlock()
	if !ok {
		return &DatabaseError{Code: "unknownConnection", Connection: id}
	}
	_ = s.close()
	return nil
}

func emptyResult(queryID string, affected *int64, started time.Time, inTx bool) QueryResult {
	return QueryResult{
		QueryID:       queryID,
		Columns:       []QueryColumn{},
		Rows:          [][]Value{},
		RowsAffected:  affected,
		Truncated:     false,
		ElapsedMs:     time.Since(started).Milliseconds(),
		InTransaction: inTx,
	}
}

func (d *MysqlDriver) ExecuteQuery(id string, request QueryRequest) (QueryResult, error) {
	sqlText := stripTerminator(request.SQL)
	isRead := isReadSQL(sqlText)
	txCmd := transactionControl(sqlText)
	if !isRead && !request.AllowMutation && txCmd == "" {
		return QueryResult{}, &DatabaseError{Code: "mutationNotConfirmed"}
	}

	s, err := d.session(id)
	if err != nil {
		return QueryResult{}, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	key := queryKey{id, request.QueryID}
	d.lock.Lock()
	d.running[key] = activeQuery{session: s, cancel: cancel}
	d.lock.Unlock()
	defer func() {
		d.lock.Lock()
		delete(d.running, key)
		d.lock.Unlock()
		cancel()
	}()

	s.opMu.Lock()
	defer s.opMu.Unlock()

	if ctx.Err() != nil {
		return QueryResult{}, &DatabaseError{Code: "cancelled", Query: request.QueryID}
	}

	started := time.Now()
	if txCmd != "" {
		if err := s.endTx(ctx, txCmd == "commit"); err != nil {
			return QueryResult{}, err
		}
		return emptyResult(request.QueryID, nil, started, s.inTx.Load()), nil
	}

	implicitCommit := isImplicitCommit(sqlText)
	if !isRead && !implicitCommit {
		if err := s.beginIfNeeded(ctx); err != nil {
			return QueryResult{}, err
		}
	}

	s.runningOnWire.Store(true)
	defer s.runningOnWire.Store(false)

	if returnsRows(sqlText) {
		rows, err := s.conn.QueryContext(ctx, sqlText)
		if implicitCommit {
			s.inTx.Store(false)
		}
		if err != nil {
			return QueryResult{}, s.queryErr(err, request.QueryID, "")
		}
		defer rows.Close()

		colTypes, err := rows.ColumnTypes()
		if err != nil {
			return QueryResult{}, s.queryErr(err, request.QueryID, "")
		}
		if len(colTypes) == 0 {
			return emptyResult(request.QueryID, nil, started, s.inTx.Load()), nil
		}

		cols := make([]QueryColumn, len(colTypes))
		kinds := make([]colKind, len(colTypes))
		for i, c := range colTypes {
			typeName, kind := classifyCol(c)
			cols[i] = QueryColumn{Name: c.Name(), DataType: typeName}
			kinds[i] = kind
		}

		capHint := min(int(request.MaxRows), 1024)
		outRows := make([][]Value, 0, capHint)
		raws := make([]sql.RawBytes, len(colTypes))
		targets := make([]any, len(colTypes))
		for i := range raws {
			targets[i] = &raws[i]
		}
		truncated := false
		for rows.Next() {
			if uint32(len(outRows)) >= request.MaxRows {
				truncated = true
				break
			}
			for i := range raws {
				raws[i] = nil
			}
			if err := rows.Scan(targets...); err != nil {
				return QueryResult{}, s.queryErr(err, request.QueryID, "")
			}
			row := make([]Value, len(colTypes))
			for i := range raws {
				row[i] = convertRawBytes(raws[i], kinds[i])
			}
			outRows = append(outRows, row)
		}
		if err := rows.Err(); err != nil {
			return QueryResult{}, s.queryErr(err, request.QueryID, "")
		}
		return QueryResult{
			QueryID:       request.QueryID,
			Columns:       cols,
			Rows:          outRows,
			RowsAffected:  nil,
			Truncated:     truncated,
			ElapsedMs:     time.Since(started).Milliseconds(),
			InTransaction: s.inTx.Load(),
		}, nil
	}

	res, err := s.conn.ExecContext(ctx, sqlText)
	if implicitCommit {
		s.inTx.Store(false)
	}
	if err != nil {
		return QueryResult{}, s.queryErr(err, request.QueryID, "")
	}
	var affectedPtr *int64
	if n, rerr := res.RowsAffected(); rerr == nil {
		affectedPtr = &n
	}
	return emptyResult(request.QueryID, affectedPtr, started, s.inTx.Load()), nil
}

func (d *MysqlDriver) CancelQuery(id, query string) error {
	d.lock.Lock()
	aq, ok := d.running[queryKey{id, query}]
	d.lock.Unlock()
	if !ok {
		return &DatabaseError{Code: "unknownQuery", Query: query}
	}
	// Prefer KILL QUERY so the session and active transaction stay alive;
	// fall back to context cancellation if the query is queued or KILL QUERY fails
	// (e.g., PolarProxy routing the killer connection to a different node).
	if aq.session.runningOnWire.Load() && aq.session.connID > 0 {
		if err := aq.session.killQuery(); err == nil {
			return nil
		}
	}
	aq.cancel()
	return nil
}

func (d *MysqlDriver) SetAutoCommit(id string, on bool) error {
	s, err := d.session(id)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if on {
		if err := s.endTx(context.Background(), true); err != nil {
			return err
		}
	}
	s.autoCommit.Store(on)
	return nil
}

func (d *MysqlDriver) Commit(id string) error {
	s, err := d.session(id)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.endTx(context.Background(), true)
}

func (d *MysqlDriver) Rollback(id string) error {
	s, err := d.session(id)
	if err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.endTx(context.Background(), false)
}
