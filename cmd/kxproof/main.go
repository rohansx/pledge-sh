// Command kxproof proves which key exchange a TLS server really negotiates.
package main

import (
	"os"

	"github.com/pledge-dev/pledge/internal/cli"
)

func main() { os.Exit(cli.KXProof(os.Args[1:], os.Stdout, os.Stderr)) }
