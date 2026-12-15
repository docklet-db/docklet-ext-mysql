// MySQL SQL classification, identifier quoting, and DDL foreign-key splitting.
package main

import (
	"slices"
	"strings"
)

func quoteIdent(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func stripTerminator(sql string) string {
	s := strings.TrimPrefix(sql, "\uFEFF")
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, ";")
	return strings.TrimSpace(s)
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIAlpha(c) || (c >= '0' && c <= '9')
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// scanMysqlWords tokenizes MySQL keywords while skipping comments and quoted literals.
// Executable comments (`/*!...*/`) set execComment=true and halt scanning so they are
// conservatively treated as potential mutations.
func scanMysqlWords(sql string) (words []string, execComment bool, multi bool) {
	s := strings.TrimPrefix(sql, "\uFEFF")
	n := len(s)
	i := 0
	sawSemi := false
	for i < n {
		c := s[i]
		switch {
		case isASCIIWhitespace(c):
			i++
		case (c == '-' && i+1 < n && s[i+1] == '-') || c == '#':
			i++
			for i < n && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && s[i+1] == '*':
			if i+2 < n && s[i+2] == '!' {
				return words, true, multi
			}
			i += 2
			for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+2 < n {
				i += 2
			} else {
				i = n
			}
		case c == '\'' || c == '"' || c == '`':
			if sawSemi {
				multi = true
			}
			i++
			for i < n {
				if c == '\'' && s[i] == '\\' && i+1 < n {
					i += 2
				} else if s[i] == c {
					if i+1 < n && s[i+1] == c {
						i += 2
					} else {
						i++
						break
					}
				} else {
					i++
				}
			}
		case c == ';':
			sawSemi = true
			i++
		default:
			if sawSemi {
				multi = true
			}
			if isASCIIAlpha(c) || c == '_' {
				start := i
				i++
				for i < n && (isASCIIAlnum(s[i]) || s[i] == '_') {
					i++
				}
				words = append(words, strings.ToUpper(s[start:i]))
			} else {
				i++
			}
		}
	}
	return words, false, multi
}

func hasModifyingWord(words []string) bool {
	for _, w := range words {
		switch w {
		case "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP",
			"TRUNCATE", "RENAME", "GRANT", "REVOKE", "CALL", "LOAD", "LOCK", "SET", "INTO":
			return true
		}
	}
	return false
}

// isReadSQL returns true only when sql is provably a single read-only statement.
func isReadSQL(sql string) bool {
	words, execComment, multi := scanMysqlWords(sql)
	if execComment || multi || len(words) == 0 {
		return false
	}
	switch words[0] {
	case "SHOW", "DESCRIBE", "DESC", "VALUES":
		return true
	case "SELECT":
		if slices.Contains(words, "INTO") {
			return false
		}
		for i := 0; i+1 < len(words); i++ {
			if words[i] == "FOR" && (words[i+1] == "UPDATE" || words[i+1] == "SHARE") {
				return false
			}
		}
		return true
	case "WITH":
		return !hasModifyingWord(words[1:])
	case "EXPLAIN":
		return !slices.Contains(words[1:], "ANALYZE") && !hasModifyingWord(words[1:])
	default:
		return false
	}
}

// returnsRows reports whether sql should be executed via QueryContext to preserve
// a result set (all read statements plus EXPLAIN ANALYZE / CALL / CHECK / CHECKSUM / ANALYZE / OPTIMIZE / REPAIR).
func returnsRows(sql string) bool {
	words, execComment, multi := scanMysqlWords(sql)
	if execComment || multi || len(words) == 0 {
		return false
	}
	switch words[0] {
	case "SELECT", "SHOW", "DESCRIBE", "DESC", "VALUES", "WITH", "EXPLAIN", "CALL", "HELP":
		return true
	default:
		return false
	}
}

// transactionControl returns "commit" or "rollback" for standalone transaction
// control statements (excluding ROLLBACK TO SAVEPOINT or chained statements).
func transactionControl(sql string) string {
	words, execComment, multi := scanMysqlWords(sql)
	if execComment || multi {
		return ""
	}
	if len(words) == 1 || (len(words) == 2 && words[1] == "WORK") {
		if words[0] == "COMMIT" {
			return "commit"
		}
		if words[0] == "ROLLBACK" {
			return "rollback"
		}
	}
	return ""
}

// isImplicitCommit reports statements that trigger an implicit commit in MySQL.
func isImplicitCommit(sql string) bool {
	words, _, _ := scanMysqlWords(sql)
	if len(words) == 0 {
		return false
	}
	switch words[0] {
	case "CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "LOCK", "UNLOCK",
		"GRANT", "REVOKE", "LOAD", "FLUSH", "OPTIMIZE", "ANALYZE", "BEGIN", "START":
		return true
	default:
		return false
	}
}

// splitMysqlForeignKeys extracts inline FOREIGN KEY constraints from SHOW CREATE TABLE
// into standalone ALTER TABLE ... ADD CONSTRAINT statements.
func splitMysqlForeignKeys(schema, table, createDDL string) ExportedDdl {
	kept := []string{}
	fks := []string{}
	qname := quoteIdent(schema) + "." + quoteIdent(table)
	for _, line := range strings.Split(createDDL, "\n") {
		t := strings.TrimSpace(line)
		u := strings.ToUpper(t)
		if strings.HasPrefix(u, "CONSTRAINT ") && strings.Contains(u, " FOREIGN KEY ") {
			fks = append(fks, "ALTER TABLE "+qname+" ADD "+strings.TrimSpace(strings.TrimRight(t, ","))+";")
		} else {
			kept = append(kept, line)
		}
	}
	for i := 0; i+1 < len(kept); i++ {
		if strings.HasPrefix(strings.TrimLeft(kept[i+1], " \t"), ")") && strings.HasSuffix(strings.TrimRight(kept[i], " \t\r"), ",") {
			trimmed := strings.TrimRight(kept[i], " \t\r")
			kept[i] = trimmed[:len(trimmed)-1]
		}
	}
	ddl := strings.TrimRight(strings.TrimSpace(strings.Join(kept, "\n")), ";") + ";"
	return ExportedDdl{
		DDL:         ddl,
		ForeignKeys: strings.Join(fks, "\n"),
	}
}
