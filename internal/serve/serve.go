// Package serve runs the hosted or self-hosted service: the web front end and
// the job workers in one process. Configuration comes from the environment.
package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pledge-dev/pledge/internal/billing"
	"github.com/pledge-dev/pledge/internal/cli"
	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/model"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/store"
	"github.com/pledge-dev/pledge/internal/web"
)

func init() { cli.Extra["serve"] = Command }

// Config is the service configuration.
type Config struct {
	Listen        string // PLEDGE_LISTEN, default :8080
	BaseURL       string // PLEDGE_BASE_URL, e.g. https://pledge.example.com
	DatabaseURL   string // PLEDGE_DATABASE_URL; empty keeps state in memory
	AppID         string // PLEDGE_GITHUB_APP_ID
	KeyFile       string // PLEDGE_GITHUB_PRIVATE_KEY_FILE
	WebhookSecret string // PLEDGE_GITHUB_WEBHOOK_SECRET
	APIURL        string // PLEDGE_GITHUB_API_URL, default https://api.github.com
	GitURL        string // PLEDGE_GITHUB_URL, default https://github.com
	AdminToken    string // PLEDGE_ADMIN_TOKEN
	SigningKey    string // PLEDGE_SIGNING_KEY, path to the record-signing seed
	SigningKeyID  string // PLEDGE_SIGNING_KEY_ID
	Workers       int    // PLEDGE_WORKERS, default 2
	DefaultPlan   string // PLEDGE_DEFAULT_PLAN for private repositories: none, team or enterprise
	TeamPrice     int    // PLEDGE_TEAM_PRICE_CENTS, per repository per month, for the usage statement
}

// FromEnv reads the configuration and reports everything missing at once.
func FromEnv(getenv func(string) string) (Config, error) {
	def := func(k, d string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return d
	}
	c := Config{
		Listen: def("PLEDGE_LISTEN", ":8080"), BaseURL: getenv("PLEDGE_BASE_URL"), DatabaseURL: getenv("PLEDGE_DATABASE_URL"),
		AppID: getenv("PLEDGE_GITHUB_APP_ID"), KeyFile: getenv("PLEDGE_GITHUB_PRIVATE_KEY_FILE"),
		WebhookSecret: getenv("PLEDGE_GITHUB_WEBHOOK_SECRET"),
		APIURL:        def("PLEDGE_GITHUB_API_URL", "https://api.github.com"), GitURL: def("PLEDGE_GITHUB_URL", "https://github.com"),
		AdminToken: getenv("PLEDGE_ADMIN_TOKEN"), SigningKey: def("PLEDGE_SIGNING_KEY", "/var/lib/pledge/signing.key"),
		SigningKeyID: def("PLEDGE_SIGNING_KEY_ID", "pledge-1"), Workers: 2,
	}
	var missing []string
	for k, v := range map[string]string{"PLEDGE_GITHUB_APP_ID": c.AppID, "PLEDGE_GITHUB_PRIVATE_KEY_FILE": c.KeyFile,
		"PLEDGE_GITHUB_WEBHOOK_SECRET": c.WebhookSecret, "PLEDGE_ADMIN_TOKEN": c.AdminToken} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		sortStrings(missing)
		return c, fmt.Errorf("missing configuration: %s", strings.Join(missing, ", "))
	}
	if len(c.AdminToken) < 16 {
		return c, errors.New("PLEDGE_ADMIN_TOKEN must be at least 16 characters")
	}
	c.DefaultPlan = def("PLEDGE_DEFAULT_PLAN", billing.None)
	if !billing.Valid(c.DefaultPlan) {
		return c, fmt.Errorf("PLEDGE_DEFAULT_PLAN %q is not a plan (none, team, enterprise)", c.DefaultPlan)
	}
	if p := getenv("PLEDGE_TEAM_PRICE_CENTS"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return c, errors.New("PLEDGE_TEAM_PRICE_CENTS must be a whole number of cents")
		}
		c.TeamPrice = n
	}
	if w := getenv("PLEDGE_WORKERS"); w != "" {
		n, err := strconv.Atoi(w)
		if err != nil || n < 1 || n > 64 {
			return c, errors.New("PLEDGE_WORKERS must be a number from 1 to 64")
		}
		c.Workers = n
	}
	return c, nil
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

// Build assembles the service from a configuration.
func Build(ctx context.Context, c Config, logf func(string, ...any)) (*web.Server, *orchestrator.Service, store.Store, error) {
	pem, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	key, err := github.ParseKey(pem)
	if err != nil {
		return nil, nil, nil, err
	}
	var st store.Store = store.NewMemory()
	if c.DatabaseURL != "" {
		if st, err = store.OpenPostgres(ctx, c.DatabaseURL); err != nil {
			return nil, nil, nil, fmt.Errorf("database: %w", err)
		}
	} else {
		logf("PLEDGE_DATABASE_URL is not set: state is kept in memory and lost on restart")
	}
	signer, err := record.LoadOrCreateSigner(c.SigningKey, c.SigningKeyID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("signing key: %w", err)
	}
	m := model.FromEnv()
	if m == nil {
		logf("no model back end configured: recipes run, cases that need tracing are reported as blocked")
	}
	svc := &orchestrator.Service{Store: st, GH: &github.Client{APIURL: c.APIURL, GitURL: c.GitURL, AppID: c.AppID, Key: key},
		Docker: &sandbox.Docker{}, Model: m, Signer: signer, BaseURL: c.BaseURL, DefaultPlan: c.DefaultPlan, Log: logf}
	srv := &web.Server{Svc: svc, Store: st, WebhookSecret: []byte(c.WebhookSecret), AdminToken: c.AdminToken, Signer: signer, TeamPriceCents: c.TeamPrice,
		Secure: strings.HasPrefix(c.BaseURL, "https://")}
	return srv, svc, st, nil
}

// Command is "pledge serve".
func Command(args []string, stdout, stderr io.Writer) int {
	logf := func(f string, a ...any) {
		fmt.Fprintf(stderr, time.Now().UTC().Format("2006-01-02T15:04:05Z ")+f+"\n", a...)
	}
	cfg, err := FromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "pledge serve:", err)
		return cli.Usage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, svc, st, err := Build(ctx, cfg, logf)
	if err != nil {
		fmt.Fprintln(stderr, "pledge serve:", err)
		return cli.Failure
	}
	defer st.Close()
	if !sandbox.Available() {
		logf("no container runtime found: scans work, fix jobs will fail until docker is available")
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintln(stderr, "pledge serve:", err)
		return cli.Failure
	}
	host, _ := os.Hostname()
	for i := 0; i < cfg.Workers; i++ {
		go svc.Work(ctx, fmt.Sprintf("%s-%d", host, i), 2*time.Second)
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hs.Shutdown(shut)
	}()
	logf("listening on %s with %d workers", ln.Addr(), cfg.Workers)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "pledge serve:", err)
		return cli.Failure
	}
	return cli.OK
}
