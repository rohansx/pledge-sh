// Command pledge scans a repository for classical key exchange, SSH and
// signing configuration, fixes it, and proves each fix.
package main

import (
	"os"

	"github.com/pledge-dev/pledge/internal/cli"
	_ "github.com/pledge-dev/pledge/internal/eval"  // pledge eval
	_ "github.com/pledge-dev/pledge/internal/serve" // pledge serve
)

func main() { os.Exit(cli.Pledge(os.Args[1:], os.Stdout, os.Stderr)) }
