// docklet-driver-mysql: Docklet's MySQL / MariaDB / PolarDB driver, a pure-Go
// process Docklet starts and talks to over stdin/stdout NDJSON (protocol.go).
// Needs no libmysqlclient and natively supports mysql_native_password,
// caching_sha2_password, and sha256_password (both TLS and RSA public-key auth).
package main

import (
	"fmt"
	"os"
)

// DriverVersion must match manifest.json's version (verified by tests).
const DriverVersion = "0.1.3"

func main() {
	if err := Serve(NewMysqlDriver(), DriverVersion, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
