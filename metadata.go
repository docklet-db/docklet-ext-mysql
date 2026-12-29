// MySQL / MariaDB / PolarDB metadata introspection (schemas, tables, columns, details, DDL).
package main

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

func nullStrPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	s := ns.String
	return &s
}

func nullIntPtr(ni sql.NullInt64) *int64 {
	if !ni.Valid {
		return nil
	}
	v := ni.Int64
	return &v
}

func isSystemMysqlSchema(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "information_schema", "mysql", "performance_schema", "sys",
		"__recyclebin", "__internal_schema", "oceanbase":
		return true
	default:
		return false
	}
}

func (d *MysqlDriver) ListSchemas(id string) ([]SchemaInfo, error) {
	s, err := d.session(id)
	if err != nil {
		return nil, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx := context.Background()
	rows, err := s.conn.QueryContext(
		ctx,
		"SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys', '__recyclebin', '__internal_schema', 'oceanbase') ORDER BY SCHEMA_NAME",
	)
	if err != nil {
		// Fallback to SHOW DATABASES for MySQL-compatible proxies/OLAP engines with partial information_schema.
		fbRows, fbErr := s.conn.QueryContext(ctx, "SHOW DATABASES")
		if fbErr != nil {
			return nil, s.queryErr(err, "", "list_schemas")
		}
		defer fbRows.Close()
		out := []SchemaInfo{}
		for fbRows.Next() {
			var name string
			if serr := fbRows.Scan(&name); serr != nil {
				return nil, s.queryErr(serr, "", "list_schemas")
			}
			if !isSystemMysqlSchema(name) {
				out = append(out, SchemaInfo{Name: name})
			}
		}
		if rerr := fbRows.Err(); rerr != nil {
			return nil, s.queryErr(rerr, "", "list_schemas")
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, nil
	}
	defer rows.Close()
	out := []SchemaInfo{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, s.queryErr(err, "", "list_schemas")
		}
		out = append(out, SchemaInfo{Name: name})
	}
	if err := rows.Err(); err != nil {
		return nil, s.queryErr(err, "", "list_schemas")
	}
	return out, nil
}

func (d *MysqlDriver) listByType(id, schema, tableType, kind string) ([]TableInfo, error) {
	s, err := d.session(id)
	if err != nil {
		return nil, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	rows, err := s.conn.QueryContext(
		context.Background(),
		"SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = ? ORDER BY TABLE_NAME",
		schema, tableType,
	)
	if err != nil {
		return nil, s.queryErr(err, "", "list_"+kind+"s")
	}
	defer rows.Close()
	out := []TableInfo{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, s.queryErr(err, "", "list_"+kind+"s")
		}
		out = append(out, TableInfo{Schema: schema, Name: name, Kind: kind})
	}
	if err := rows.Err(); err != nil {
		return nil, s.queryErr(err, "", "list_"+kind+"s")
	}
	return out, nil
}

func (d *MysqlDriver) ListTables(id, schema string) ([]TableInfo, error) {
	return d.listByType(id, schema, "BASE TABLE", "table")
}

func (d *MysqlDriver) ListViews(id, schema string) ([]TableInfo, error) {
	return d.listByType(id, schema, "VIEW", "view")
}

func (d *MysqlDriver) DescribeTable(id, schema, table string) (TableDescription, error) {
	s, err := d.session(id)
	if err != nil {
		return TableDescription{}, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx := context.Background()
	rows, err := s.conn.QueryContext(
		ctx,
		"SELECT c.COLUMN_NAME, c.COLUMN_TYPE, c.IS_NULLABLE, IF(k.COLUMN_NAME IS NOT NULL, 1, 0), c.COLUMN_DEFAULT, NULLIF(c.COLUMN_COMMENT, ''), t.TABLE_TYPE "+
			"FROM information_schema.COLUMNS c "+
			"JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME "+
			"LEFT JOIN information_schema.KEY_COLUMN_USAGE k ON k.TABLE_SCHEMA = c.TABLE_SCHEMA AND k.TABLE_NAME = c.TABLE_NAME AND k.COLUMN_NAME = c.COLUMN_NAME AND k.CONSTRAINT_NAME = 'PRIMARY' "+
			"WHERE c.TABLE_SCHEMA = ? AND c.TABLE_NAME = ? ORDER BY c.ORDINAL_POSITION",
		schema, table,
	)
	if err != nil {
		// Degrade cleanly to plain information_schema.COLUMNS (using COLUMN_KEY = 'PRI') for
		// MySQL-compatible engines (e.g. Doris, StarRocks, ClickHouse-MySQL) lacking KEY_COLUMN_USAGE.
		fbRows, fbErr := s.conn.QueryContext(
			ctx,
			"SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, CASE WHEN COLUMN_KEY = 'PRI' THEN 1 ELSE 0 END, COLUMN_DEFAULT, NULLIF(COLUMN_COMMENT, '') "+
				"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
			schema, table,
		)
		if fbErr != nil {
			return TableDescription{}, s.queryErr(err, "", "describe_table")
		}
		defer fbRows.Close()
		cols := []ColumnInfo{}
		for fbRows.Next() {
			var (
				name, dataType, nullable string
				isPK                     int64
				defVal, comment          sql.NullString
			)
			if serr := fbRows.Scan(&name, &dataType, &nullable, &isPK, &defVal, &comment); serr != nil {
				return TableDescription{}, s.queryErr(serr, "", "describe_table")
			}
			cols = append(cols, ColumnInfo{
				Name:         name,
				DataType:     dataType,
				Nullable:     nullable == "YES",
				PrimaryKey:   isPK != 0,
				DefaultValue: nullStrPtr(defVal),
				Comment:      nullStrPtr(comment),
			})
		}
		if rerr := fbRows.Err(); rerr != nil {
			return TableDescription{}, s.queryErr(rerr, "", "describe_table")
		}
		if len(cols) == 0 {
			return TableDescription{}, &DatabaseError{Code: "query", Message: fmt.Sprintf("table or view %s.%s not found", schema, table)}
		}
		return TableDescription{
			Table:   TableInfo{Schema: schema, Name: table, Kind: "table"},
			Columns: cols,
		}, nil
	}
	defer rows.Close()

	cols := []ColumnInfo{}
	kind := "table"
	first := true
	for rows.Next() {
		var (
			name, dataType, nullable, tableType string
			isPK                                int64
			defVal, comment                     sql.NullString
		)
		if err := rows.Scan(&name, &dataType, &nullable, &isPK, &defVal, &comment, &tableType); err != nil {
			return TableDescription{}, s.queryErr(err, "", "describe_table")
		}
		if first {
			if tableType == "VIEW" {
				kind = "view"
			}
			first = false
		}
		cols = append(cols, ColumnInfo{
			Name:         name,
			DataType:     dataType,
			Nullable:     nullable == "YES",
			PrimaryKey:   isPK != 0,
			DefaultValue: nullStrPtr(defVal),
			Comment:      nullStrPtr(comment),
		})
	}
	if err := rows.Err(); err != nil {
		return TableDescription{}, s.queryErr(err, "", "describe_table")
	}
	if len(cols) == 0 {
		return TableDescription{}, &DatabaseError{Code: "query", Message: fmt.Sprintf("table or view %s.%s not found", schema, table)}
	}
	return TableDescription{
		Table:   TableInfo{Schema: schema, Name: table, Kind: kind},
		Columns: cols,
	}, nil
}

func (d *MysqlDriver) DescribeDetails(id, schema, table string) (TableDetails, error) {
	s, err := d.session(id)
	if err != nil {
		return TableDetails{}, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx := context.Background()

	var (
		ttype                                  string
		comment, created, lastDDL, engine, opt sql.NullString
		numRows, sizeBytes                     sql.NullInt64
	)
	err = s.conn.QueryRowContext(
		ctx,
		"SELECT TABLE_TYPE, NULLIF(TABLE_COMMENT, ''), CAST(TABLE_ROWS AS SIGNED), CAST(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS SIGNED), "+
			"DATE_FORMAT(CREATE_TIME, '%Y-%m-%d %H:%i:%s'), DATE_FORMAT(UPDATE_TIME, '%Y-%m-%d %H:%i:%s'), ENGINE, CREATE_OPTIONS "+
			"FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
		schema, table,
	).Scan(&ttype, &comment, &numRows, &sizeBytes, &created, &lastDDL, &engine, &opt)
	if err == sql.ErrNoRows {
		return TableDetails{}, &DatabaseError{Code: "query", Message: fmt.Sprintf("%s.%s 不存在", schema, table)}
	}
	if err != nil {
		// Degrade cleanly if extended TABLES columns / DATE_FORMAT are unsupported on a derivative engine.
		fbErr := s.conn.QueryRowContext(
			ctx,
			"SELECT TABLE_TYPE, NULLIF(TABLE_COMMENT, '') FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
			schema, table,
		).Scan(&ttype, &comment)
		if fbErr == sql.ErrNoRows {
			return TableDetails{}, &DatabaseError{Code: "query", Message: fmt.Sprintf("%s.%s 不存在", schema, table)}
		}
		if fbErr != nil {
			return TableDetails{}, s.queryErr(err, "", "describe_details")
		}
	}

	details := TableDetails{
		Comment:      nullStrPtr(comment),
		Indexes:      []IndexInfo{},
		Constraints:  []ConstraintInfo{},
		ReferencedBy: []ReferencingKey{},
		Triggers:     []TriggerInfo{},
		Stats: TableStats{
			NumRows:     nullIntPtr(numRows),
			SizeBytes:   nullIntPtr(sizeBytes),
			Tablespace:  nullStrPtr(engine),
			Partitioned: opt.Valid && strings.Contains(strings.ToLower(opt.String), "partitioned"),
			Temporary:   false,
			Created:     nullStrPtr(created),
			LastDDL:     nullStrPtr(lastDDL),
		},
	}

	if ttype == "VIEW" {
		var viewDef sql.NullString
		if err := s.conn.QueryRowContext(
			ctx,
			"SELECT VIEW_DEFINITION FROM information_schema.VIEWS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
			schema, table,
		).Scan(&viewDef); err == nil {
			details.ViewQuery = nullStrPtr(viewDef)
		}
		return details, nil
	}

	// Indexes (best-effort for MySQL-compatible engines where STATISTICS may be absent)
	if idxRows, ierr := s.conn.QueryContext(
		ctx,
		"SELECT INDEX_NAME, NON_UNIQUE, COALESCE(COLUMN_NAME, ''), INDEX_TYPE, COLLATION "+
			"FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY INDEX_NAME, SEQ_IN_INDEX",
		schema, table,
	); ierr == nil {
		idxMap := map[string]*IndexInfo{}
		idxNames := []string{}
		for idxRows.Next() {
			var (
				name, col, idxType string
				nonUnique          int64
				coll               sql.NullString
			)
			if idxRows.Scan(&name, &nonUnique, &col, &idxType, &coll) != nil {
				continue
			}
			info, exists := idxMap[name]
			if !exists {
				var constraint *string
				if name == "PRIMARY" || nonUnique == 0 {
					c := name
					constraint = &c
				}
				info = &IndexInfo{
					Name:       name,
					Columns:    []IndexColumn{},
					Unique:     nonUnique == 0,
					IndexType:  idxType,
					Status:     "VALID",
					Constraint: constraint,
				}
				idxMap[name] = info
				idxNames = append(idxNames, name)
			}
			colName := col
			if colName == "" {
				colName = "<expr>"
			}
			info.Columns = append(info.Columns, IndexColumn{
				Name:       colName,
				Descending: coll.Valid && coll.String == "D",
				Expression: col == "",
			})
		}
		idxRows.Close()
		sort.Strings(idxNames)
		for _, n := range idxNames {
			details.Indexes = append(details.Indexes, *idxMap[n])
		}
	}

	// Constraints (best-effort for MySQL-compatible OLAP/distributed engines lacking TABLE_CONSTRAINTS / KEY_COLUMN_USAGE)
	type conRow struct{ name, ctype string }
	conList := []conRow{}
	if conRows, cerr := s.conn.QueryContext(
		ctx,
		"SELECT CONSTRAINT_NAME, CONSTRAINT_TYPE FROM information_schema.TABLE_CONSTRAINTS "+
			"WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND CONSTRAINT_TYPE IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY') "+
			"ORDER BY CASE CONSTRAINT_TYPE WHEN 'PRIMARY KEY' THEN 1 WHEN 'UNIQUE' THEN 2 ELSE 3 END, CONSTRAINT_NAME",
		schema, table,
	); cerr == nil {
		for conRows.Next() {
			var cn, ct string
			if conRows.Scan(&cn, &ct) == nil {
				conList = append(conList, conRow{cn, ct})
			}
		}
		conRows.Close()
	}

	type kcuEntry struct {
		col       string
		refSchema sql.NullString
		refTable  sql.NullString
		refColumn sql.NullString
	}
	type kcuKey struct {
		name string
		isFK bool
	}
	kcuMap := map[kcuKey][]kcuEntry{}
	if len(conList) > 0 {
		if kcuRows, kerr := s.conn.QueryContext(
			ctx,
			"SELECT CONSTRAINT_NAME, COLUMN_NAME, REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME "+
				"FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION",
			schema, table,
		); kerr == nil {
			for kcuRows.Next() {
				var (
					cn, col    string
					rs, rt, rc sql.NullString
				)
				if kcuRows.Scan(&cn, &col, &rs, &rt, &rc) != nil {
					continue
				}
				k := kcuKey{name: cn, isFK: rt.Valid}
				kcuMap[k] = append(kcuMap[k], kcuEntry{col: col, refSchema: rs, refTable: rt, refColumn: rc})
			}
			kcuRows.Close()
		}
	}

	// Best-effort for distributed engines (e.g. PolarDB-X) where REFERENTIAL_CONSTRAINTS / TRIGGERS may be absent.
	delRules := map[string]string{}
	if rcRows, rerr := s.conn.QueryContext(
		ctx,
		"SELECT CONSTRAINT_NAME, DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = ? AND TABLE_NAME = ?",
		schema, table,
	); rerr == nil {
		for rcRows.Next() {
			var cn, dr string
			if rcRows.Scan(&cn, &dr) == nil {
				delRules[cn] = dr
			}
		}
		rcRows.Close()
	}

	for _, c := range conList {
		kind := "foreignKey"
		switch c.ctype {
		case "PRIMARY KEY":
			kind = "primaryKey"
		case "UNIQUE":
			kind = "unique"
		}
		isFK := kind == "foreignKey"
		entries := kcuMap[kcuKey{name: c.name, isFK: isFK}]
		cols := make([]string, 0, len(entries))
		for _, e := range entries {
			cols = append(cols, e.col)
		}
		var refs *ForeignKeyTarget
		if isFK && len(entries) > 0 && entries[0].refSchema.Valid && entries[0].refTable.Valid {
			refCols := []string{}
			for _, e := range entries {
				if e.refColumn.Valid {
					refCols = append(refCols, e.refColumn.String)
				}
			}
			onDelete := delRules[c.name]
			if onDelete == "" {
				onDelete = "RESTRICT"
			}
			refs = &ForeignKeyTarget{
				Schema:   entries[0].refSchema.String,
				Table:    entries[0].refTable.String,
				Columns:  refCols,
				OnDelete: onDelete,
			}
		}
		details.Constraints = append(details.Constraints, ConstraintInfo{
			Name:          c.name,
			Kind:          kind,
			Columns:       cols,
			Enabled:       true,
			Validated:     true,
			GeneratedName: false,
			Condition:     nil,
			References:    refs,
		})
	}

	// Referenced-by foreign keys (best-effort)
	if refRows, rerr := s.conn.QueryContext(
		ctx,
		"SELECT k.CONSTRAINT_NAME, k.TABLE_SCHEMA, k.TABLE_NAME, k.COLUMN_NAME, k.REFERENCED_COLUMN_NAME, rc.DELETE_RULE "+
			"FROM information_schema.KEY_COLUMN_USAGE k "+
			"JOIN information_schema.REFERENTIAL_CONSTRAINTS rc ON rc.CONSTRAINT_SCHEMA = k.TABLE_SCHEMA AND rc.CONSTRAINT_NAME = k.CONSTRAINT_NAME "+
			"WHERE k.REFERENCED_TABLE_SCHEMA = ? AND k.REFERENCED_TABLE_NAME = ? "+
			"ORDER BY k.TABLE_SCHEMA, k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION",
		schema, table,
	); rerr == nil {
		type refKey struct{ rs, rt, cn string }
		refMap := map[refKey]*ReferencingKey{}
		refOrder := []refKey{}
		for refRows.Next() {
			var cn, rs, rt, col, rcol, del string
			if refRows.Scan(&cn, &rs, &rt, &col, &rcol, &del) != nil {
				continue
			}
			rk := refKey{rs, rt, cn}
			e, exists := refMap[rk]
			if !exists {
				e = &ReferencingKey{
					Name:              cn,
					Schema:            rs,
					Table:             rt,
					Columns:           []string{},
					ReferencedColumns: []string{},
					OnDelete:          del,
					Enabled:           true,
				}
				refMap[rk] = e
				refOrder = append(refOrder, rk)
			}
			e.Columns = append(e.Columns, col)
			e.ReferencedColumns = append(e.ReferencedColumns, rcol)
		}
		refRows.Close()
		for _, rk := range refOrder {
			details.ReferencedBy = append(details.ReferencedBy, *refMap[rk])
		}
	}

	// Triggers (best-effort)
	if trgRows, terr := s.conn.QueryContext(
		ctx,
		"SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT "+
			"FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA = ? AND EVENT_OBJECT_TABLE = ? ORDER BY TRIGGER_NAME",
		schema, table,
	); terr == nil {
		for trgRows.Next() {
			var name, timing, event, body string
			if trgRows.Scan(&name, &timing, &event, &body) != nil {
				continue
			}
			details.Triggers = append(details.Triggers, TriggerInfo{
				Name:    name,
				Timing:  timing,
				Event:   event,
				Enabled: true,
				Source:  fmt.Sprintf("CREATE TRIGGER %s %s %s ON %s FOR EACH ROW\n%s", quoteIdent(name), timing, event, quoteIdent(table), body),
			})
		}
		trgRows.Close()
	}

	return details, nil
}

func (d *MysqlDriver) ObjectDDL(id, schema, name string) (string, error) {
	s, err := d.session(id)
	if err != nil {
		return "", err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx := context.Background()
	rows, err := s.conn.QueryContext(
		ctx,
		fmt.Sprintf("SHOW CREATE TABLE %s.%s", quoteIdent(schema), quoteIdent(name)),
	)
	if err != nil {
		// Some MySQL-compatible engines require SHOW CREATE VIEW for views.
		vRows, vErr := s.conn.QueryContext(
			ctx,
			fmt.Sprintf("SHOW CREATE VIEW %s.%s", quoteIdent(schema), quoteIdent(name)),
		)
		if vErr != nil {
			return "", s.queryErr(err, "", "object_ddl")
		}
		rows = vRows
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return "", s.queryErr(err, "", "object_ddl")
	}
	if len(cols) < 2 {
		return "", internalError("SHOW CREATE TABLE 返回格式无效")
	}
	if !rows.Next() {
		if rerr := rows.Err(); rerr != nil {
			return "", s.queryErr(rerr, "", "object_ddl")
		}
		return "", &DatabaseError{Code: "query", Message: fmt.Sprintf("%s.%s 不存在", schema, name)}
	}
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return "", s.queryErr(err, "", "object_ddl")
	}
	if !vals[1].Valid {
		return "", internalError("SHOW CREATE TABLE 返回格式无效")
	}
	ddl := strings.TrimRight(strings.TrimSpace(vals[1].String), ";") + ";"
	return ddl, nil
}

func (d *MysqlDriver) ListObjects(id, schema string) ([]SchemaObject, error) {
	s, err := d.session(id)
	if err != nil {
		return nil, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ctx := context.Background()

	type rowObj struct{ tt, name string }
	list := []rowObj{}
	rows, err := s.conn.QueryContext(
		ctx,
		"SELECT TABLE_TYPE, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_TYPE IN ('BASE TABLE', 'VIEW') ORDER BY TABLE_TYPE, TABLE_NAME",
		schema,
	)
	if err != nil {
		return nil, s.queryErr(err, "", "list_objects")
	}
	for rows.Next() {
		var tt, name string
		if err := rows.Scan(&tt, &name); err != nil {
			rows.Close()
			return nil, s.queryErr(err, "", "list_objects")
		}
		list = append(list, rowObj{tt, name})
	}
	rerr := rows.Err()
	rows.Close()
	if rerr != nil {
		return nil, s.queryErr(rerr, "", "list_objects")
	}

	refs := map[string][]string{}
	if refRows, ferr := s.conn.QueryContext(
		ctx,
		"SELECT DISTINCT TABLE_NAME, REFERENCED_TABLE_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = ? AND REFERENCED_TABLE_SCHEMA = ? AND REFERENCED_TABLE_NAME IS NOT NULL",
		schema, schema,
	); ferr == nil {
		for refRows.Next() {
			var t, r string
			if refRows.Scan(&t, &r) == nil {
				refs[t] = append(refs[t], r)
			}
		}
		refRows.Close()
	}

	out := make([]SchemaObject, 0, len(list))
	for _, item := range list {
		kind := "TABLE"
		if item.tt == "VIEW" {
			kind = "VIEW"
		}
		r := []string{}
		if kind == "TABLE" {
			if found := refs[item.name]; len(found) > 0 {
				r = found
			}
		}
		out = append(out, SchemaObject{Kind: kind, Name: item.name, References: r})
	}
	return out, nil
}

func (d *MysqlDriver) ExportDDL(id, schema, kind, name string) (ExportedDdl, error) {
	raw, err := d.ObjectDDL(id, schema, name)
	if err != nil {
		return ExportedDdl{}, err
	}
	if strings.EqualFold(kind, "VIEW") {
		return ExportedDdl{DDL: raw, ForeignKeys: ""}, nil
	}
	return splitMysqlForeignKeys(schema, name, raw), nil
}
