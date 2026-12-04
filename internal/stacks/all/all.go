// Package all registers every supported stack. Import it for side effects.
package all

import (
	_ "github.com/pledge-dev/pledge/internal/stacks/apache"
	_ "github.com/pledge-dev/pledge/internal/stacks/aws"
	_ "github.com/pledge-dev/pledge/internal/stacks/azure"
	_ "github.com/pledge-dev/pledge/internal/stacks/caddy"
	_ "github.com/pledge-dev/pledge/internal/stacks/envoy"
	_ "github.com/pledge-dev/pledge/internal/stacks/gcp"
	_ "github.com/pledge-dev/pledge/internal/stacks/gosvc"
	_ "github.com/pledge-dev/pledge/internal/stacks/haproxy"
	_ "github.com/pledge-dev/pledge/internal/stacks/java"
	_ "github.com/pledge-dev/pledge/internal/stacks/jwt"
	_ "github.com/pledge-dev/pledge/internal/stacks/k8s"
	_ "github.com/pledge-dev/pledge/internal/stacks/nginx"
	_ "github.com/pledge-dev/pledge/internal/stacks/node"
	_ "github.com/pledge-dev/pledge/internal/stacks/openssh"
	_ "github.com/pledge-dev/pledge/internal/stacks/pki"
	_ "github.com/pledge-dev/pledge/internal/stacks/python"
	_ "github.com/pledge-dev/pledge/internal/stacks/rust"
	_ "github.com/pledge-dev/pledge/internal/stacks/traefik"
)
