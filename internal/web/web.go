// Package web serves the webhook endpoints, the status pages, the policy
// editor, pledge records and evidence exports.
package web

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pledge-dev/pledge/internal/selftls"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/billing"
	"github.com/pledge-dev/pledge/internal/export"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/forge"
	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/scan"
	"github.com/pledge-dev/pledge/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"where": func(ep finding.Endpoint) string {
		if ep.Line > 0 {
			return fmt.Sprintf("%s:%d", ep.File, ep.Line)
		}
		return ep.File
	},
	"ago": func(t time.Time) string {
		if t.IsZero() || t.Unix() <= 0 {
			return "never"
		}
		return t.UTC().Format("2006-01-02 15:04 UTC")
	},
	"join":     strings.Join,
	"repopath": orchestrator.RepoPath,
	"forgename": func(name string) string {
		switch forge.Name(name) {
		case forge.GitLab:
			return "GitLab"
		case forge.Bitbucket:
			return "Bitbucket"
		}
		return "GitHub"
	},
}).ParseFS(templateFS, "templates/*.html"))

// Server is the HTTP front end.
type Server struct {
	Svc   *orchestrator.Service
	Store store.Store
	// WebhookSecret authenticates GitHub deliveries.
	WebhookSecret []byte
	// GitLabWebhookSecret and BitbucketWebhookSecret authenticate deliveries
	// from those hosts. While one is empty, or its host is not configured on
	// Svc, that host's endpoint answers 404.
	GitLabWebhookSecret    []byte
	BitbucketWebhookSecret []byte
	// AdminToken signs people in. Empty disables every page that needs it.
	AdminToken string
	// Signer's public key is published at /keys so anyone can check a record.
	Signer *record.LocalSigner
	// TeamPriceCents is the per-repository monthly price used on the usage
	// statement. Zero meters without pricing.
	TeamPriceCents int
	// Secure marks cookies HTTPS-only (set unless serving plain HTTP locally).
	Secure bool
	Now    func() time.Time

	sessionKey []byte
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	if s.sessionKey == nil {
		s.sessionKey = make([]byte, 32)
		rand.Read(s.sessionKey)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("POST /webhooks/github", s.webhook)
	mux.HandleFunc("POST /webhooks/gitlab", s.forgeWebhook(forge.GitLab, s.GitLabWebhookSecret))
	mux.HandleFunc("POST /webhooks/bitbucket", s.forgeWebhook(forge.Bitbucket, s.BitbucketWebhookSecret))
	mux.HandleFunc("POST /repos", s.auth(s.postRegister))
	mux.HandleFunc("POST /repos/{owner}/{name}/remove", s.auth(s.postRemove))
	mux.HandleFunc("GET /records/{id}", s.recordPage)
	mux.HandleFunc("GET /keys", s.keys)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.auth(s.logout))
	mux.HandleFunc("GET /{$}", s.auth(s.index))
	mux.HandleFunc("GET /repos/{owner}/{name}", s.auth(s.repoPage))
	mux.HandleFunc("POST /repos/{owner}/{name}/scan", s.auth(s.postScan))
	mux.HandleFunc("POST /repos/{owner}/{name}/fix", s.auth(s.postFix))
	mux.HandleFunc("POST /repos/{owner}/{name}/autofix", s.auth(s.postAutoFix))
	mux.HandleFunc("GET /repos/{owner}/{name}/policy", s.auth(s.policyPage))
	mux.HandleFunc("POST /repos/{owner}/{name}/policy", s.auth(s.postPolicy))
	mux.HandleFunc("GET /repos/{owner}/{name}/export/{format}", s.auth(s.exportFile))
	mux.HandleFunc("GET /repos/{owner}/{name}/jobs/{id}", s.auth(s.jobJSON))
	mux.HandleFunc("POST /repos/{owner}/{name}/plan", s.auth(s.postPlan))
	mux.HandleFunc("GET /usage.csv", s.auth(s.usageCSV))
	mux.HandleFunc("GET /self-tls.json", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(selftls.Default.Seen())
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 25<<20))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if !github.VerifySignature(s.WebhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	if err := s.Svc.HandleEvent(r.Context(), r.Header.Get("X-GitHub-Event"), body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// forgeWebhook receives deliveries from GitLab or Bitbucket. The host's own
// client verifies the delivery (a token or an HMAC, by host) before anything
// in the body is read, and events act only on that host's repositories.
func (s *Server) forgeWebhook(name string, secret []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f := s.Svc.Forge(name)
		if f == nil || len(secret) == 0 {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 25<<20))
		if err != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		ok, err := s.Svc.Webhook(r.Context(), f, name, secret, r.Header, body)
		if !ok {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

// Sessions are a signed expiry time; there is one operator role.
func (s *Server) sign(msg string) string {
	m := hmac.New(sha256.New, s.sessionKey)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) session(r *http.Request) (string, bool) {
	c, err := r.Cookie("pledge_session")
	if err != nil {
		return "", false
	}
	exp, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.sign("session:"+exp))) {
		return "", false
	}
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil || s.now().After(t) {
		return "", false
	}
	return c.Value, true
}

func (s *Server) csrf(session string) string { return s.sign("csrf:" + session) }

type ctxKey struct{}

func (s *Server) auth(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.session(r)
		if !ok {
			if r.Method == "GET" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				http.Error(w, "sign in first", http.StatusUnauthorized)
			}
			return
		}
		if r.Method != "GET" && !hmac.Equal([]byte(r.FormValue("csrf")), []byte(s.csrf(sess))) {
			http.Error(w, "form expired; reload the page", http.StatusForbidden)
			return
		}
		next(w, r, s.csrf(sess))
	}
}

func (s *Server) render(w http.ResponseWriter, name string, data map[string]any) {
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b.Bytes())
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login.html", map[string]any{"Title": "Sign in", "Disabled": s.AdminToken == ""})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	tok := r.FormValue("token")
	if s.AdminToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login.html", map[string]any{"Title": "Sign in", "Error": "That token is not valid.", "Disabled": s.AdminToken == ""})
		return
	}
	exp := s.now().Add(12 * time.Hour).UTC().Format(time.RFC3339)
	http.SetCookie(w, &http.Cookie{Name: "pledge_session", Value: exp + "." + s.sign("session:"+exp), Path: "/",
		HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ string) {
	http.SetCookie(w, &http.Cookie{Name: "pledge_session", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

type repoRow struct {
	Repo   *store.Repo
	Counts scan.Counts
	Total  int
}

func findingsOf(items []store.Item) []finding.Finding {
	fs := make([]finding.Finding, len(items))
	for i, it := range items {
		fs[i] = it.Finding
	}
	return fs
}

func (s *Server) index(w http.ResponseWriter, r *http.Request, csrf string) {
	s.showIndex(w, r, csrf, nil)
}

func (s *Server) showIndex(w http.ResponseWriter, r *http.Request, csrf string, extra map[string]any) {
	repos, err := s.Store.ListRepos(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var rows []repoRow
	var total scan.Counts
	for _, rp := range repos {
		items, _ := s.Store.Findings(r.Context(), rp.FullName)
		c := scan.Count(findingsOf(items))
		rows = append(rows, repoRow{rp, c, len(items)})
		total.Ready += c.Ready
		total.Pending += c.Pending
		total.Blocked += c.Blocked
		total.Unverified += c.Unverified
		total.Recorded += c.Recorded
	}
	data := map[string]any{"Title": "Repositories", "Rows": rows, "Total": total, "CSRF": csrf, "Forges": s.registrable(),
		"Own": selftls.Default.Seen(), "OwnStrict": selftls.Default.Strict}
	for k, v := range extra {
		data[k] = v
	}
	s.render(w, "index.html", data)
}

type forgeOption struct{ Name, Label, Hint string }

// registrable lists the hosts a repository can be registered on by hand.
func (s *Server) registrable() []forgeOption {
	var out []forgeOption
	if s.Svc.Forge(forge.GitLab) != nil {
		out = append(out, forgeOption{forge.GitLab, "GitLab", "group/project"})
	}
	if s.Svc.Forge(forge.Bitbucket) != nil {
		out = append(out, forgeOption{forge.Bitbucket, "Bitbucket", "workspace/repository"})
	}
	return out
}

// postRegister adds a GitLab or Bitbucket repository. Those hosts send no
// installation event, so an operator names the repository here.
func (s *Server) postRegister(w http.ResponseWriter, r *http.Request, csrf string) {
	name, host := strings.TrimSpace(r.FormValue("repo")), r.FormValue("forge")
	rp, err := s.Svc.Register(r.Context(), host, name)
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.showIndex(w, r, csrf, map[string]any{"Error": err.Error(), "Entered": name, "Chosen": host})
		return
	}
	back(w, r, rp, "registered")
}

// postRemove removes a repository that was registered by hand.
func (s *Server) postRemove(w http.ResponseWriter, r *http.Request, _ string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	if err := s.Svc.Unregister(r.Context(), rp.FullName); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) repo(w http.ResponseWriter, r *http.Request) (*store.Repo, bool) {
	rp, err := s.Store.GetRepo(r.Context(), r.PathValue("owner")+"/"+r.PathValue("name"))
	if err != nil {
		http.NotFound(w, r)
		return nil, false
	}
	return rp, true
}

func (s *Server) repoPage(w http.ResponseWriter, r *http.Request, csrf string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	items, _ := s.Store.Findings(r.Context(), rp.FullName)
	jobs, _ := s.Store.Jobs(r.Context(), rp.FullName, 15)
	usage, _ := s.Store.GetUsage(r.Context(), rp.FullName, s.now().UTC().Format("2006-01"))
	s.render(w, "repo.html", map[string]any{"Title": rp.FullName, "Repo": rp, "Items": items, "Jobs": jobs,
		"Counts": scan.Count(findingsOf(items)), "Usage": usage,
		"Plans": []string{billing.None, billing.Team, billing.Enterprise, billing.OpenSource}, "CSRF": csrf, "Notice": r.URL.Query().Get("notice"),
		"ByHand": forge.Name(rp.Forge) != forge.GitHub})
}

func back(w http.ResponseWriter, r *http.Request, rp *store.Repo, notice string) {
	http.Redirect(w, r, orchestrator.RepoPath(rp.FullName)+"?notice="+notice, http.StatusSeeOther)
}

func (s *Server) postScan(w http.ResponseWriter, r *http.Request, _ string) {
	if rp, ok := s.repo(w, r); ok {
		if _, err := s.Svc.RequestScan(r.Context(), rp.FullName); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		back(w, r, rp, "scan-queued")
	}
}

func (s *Server) postFix(w http.ResponseWriter, r *http.Request, _ string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	id := r.FormValue("endpoint")
	items, _ := s.Store.Findings(r.Context(), rp.FullName)
	for _, it := range items {
		if it.Finding.Endpoint.ID == id {
			if _, err := s.Svc.RequestFix(r.Context(), rp.FullName, id); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			back(w, r, rp, "fix-queued")
			return
		}
	}
	http.Error(w, "no such endpoint", http.StatusNotFound)
}

func (s *Server) postAutoFix(w http.ResponseWriter, r *http.Request, _ string) {
	if rp, ok := s.repo(w, r); ok {
		rp.AutoFix = r.FormValue("on") == "1"
		if err := s.Store.UpsertRepo(r.Context(), rp); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		back(w, r, rp, "saved")
	}
}

func (s *Server) policyPage(w http.ResponseWriter, r *http.Request, csrf string) {
	if rp, ok := s.repo(w, r); ok {
		s.showPolicy(w, r, rp, csrf, rp.PolicyYAML, "")
	}
}

func (s *Server) showPolicy(w http.ResponseWriter, r *http.Request, rp *store.Repo, csrf, text, problem string) {
	if text == "" {
		def, _ := policy.Default().Marshal()
		text = string(def)
	}
	hist, _ := s.Store.PolicyHistory(r.Context(), rp.FullName)
	s.render(w, "policy.html", map[string]any{"Title": "Policy for " + rp.FullName, "Repo": rp, "YAML": text, "Error": problem,
		"History": hist, "CSRF": csrf, "FromFile": rp.PolicyYAML == ""})
}

func (s *Server) postPolicy(w http.ResponseWriter, r *http.Request, csrf string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	text := strings.ReplaceAll(r.FormValue("yaml"), "\r\n", "\n")
	if _, err := s.Svc.SetPolicy(r.Context(), rp.FullName, text, "operator"); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.showPolicy(w, r, rp, csrf, text, err.Error())
		return
	}
	back(w, r, rp, "policy-saved")
}

func (s *Server) exportFile(w http.ResponseWriter, r *http.Request, _ string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	items, _ := s.Store.Findings(r.Context(), rp.FullName)
	fs := findingsOf(items)
	name := strings.ReplaceAll(rp.FullName, "/", "-")
	send := func(ctype, file string, data []byte) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
		w.Write(data)
	}
	switch r.PathValue("format") {
	case "cyclonedx":
		data, _ := export.CycloneDX(fs, rp.FullName, s.now())
		send("application/vnd.cyclonedx+json", name+".cdx.json", data)
	case "sarif":
		data, _ := export.SARIF(fs)
		send("application/sarif+json", name+".sarif", data)
	case "csv":
		send("text/csv", name+".csv", []byte(export.CSV(fs)))
	case "evidence":
		if !billing.Allows(rp.Plan, billing.Evidence) {
			http.Error(w, billing.Refusal(rp.Plan, billing.Evidence), http.StatusPaymentRequired)
			return
		}
		data, err := s.evidence(r, rp, fs)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		send("application/zip", name+"-evidence.zip", data)
	default:
		http.NotFound(w, r)
	}
}

// evidence bundles what an auditor asks for: the inventory, every signed
// record, the policy history and the public key that checks the signatures.
func (s *Server) evidence(r *http.Request, rp *store.Repo, fs []finding.Finding) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) {
		f, _ := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: s.now()})
		f.Write(data)
	}
	cdx, _ := export.CycloneDX(fs, rp.FullName, s.now())
	add("inventory.cdx.json", cdx)
	add("findings.csv", []byte(export.CSV(fs)))
	recs, err := s.Store.Records(r.Context(), rp.FullName)
	if err != nil {
		return nil, err
	}
	for _, doc := range recs {
		var rec record.Record
		if json.Unmarshal(doc, &rec) == nil && rec.ID != "" {
			add("records/"+rec.ID+".json", doc)
		}
	}
	hist, _ := s.Store.PolicyHistory(r.Context(), rp.FullName)
	hj, _ := json.MarshalIndent(hist, "", "  ")
	add("policy-history.json", hj)
	if s.Signer != nil {
		add("signing-key.pub", []byte(s.keyLine()))
	}
	add("README.txt", []byte("Pledge evidence for "+rp.FullName+", exported "+s.now().UTC().Format(time.RFC3339)+
		".\n\nrecords/ holds one signed record per fix. Check any of them with:\n\n  pledge record verify -pub signing-key.pub records/<id>.json\n"))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (s *Server) keyLine() string {
	return fmt.Sprintf("%s %s %s\n", s.Signer.Alg(), s.Signer.KeyID(), base64.StdEncoding.EncodeToString(s.Signer.PublicKey()))
}

func (s *Server) keys(w http.ResponseWriter, r *http.Request) {
	if s.Signer == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, s.keyLine())
}

// recordPage is reachable by anyone holding the link in a pull request: the
// identifier carries 80 random bits and the record holds no secrets.
func (s *Server) recordPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw := strings.HasSuffix(id, ".json")
	id = strings.TrimSuffix(id, ".json")
	doc, err := s.Store.GetRecord(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if raw {
		w.Header().Set("Content-Type", "application/json")
		w.Write(doc)
		return
	}
	var rec record.Record
	if err := json.Unmarshal(doc, &rec); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	verdict := "No signing key is configured on this server, so the signature was not checked here."
	valid := false
	if s.Signer != nil {
		if err := rec.Verify(record.Keyring{s.Signer.KeyID(): s.Signer.PublicKey()}); err != nil {
			verdict = "Signature check failed: " + err.Error()
		} else {
			valid, verdict = true, "Signature valid."
		}
	}
	s.render(w, "record.html", map[string]any{"Title": "Record " + rec.ID, "Rec": rec, "Valid": valid, "Verdict": verdict})
}

func (s *Server) jobJSON(w http.ResponseWriter, r *http.Request, _ string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	var id int64
	fmt.Sscan(r.PathValue("id"), &id)
	job, err := s.Store.GetJob(r.Context(), id)
	if err != nil || job.Repo != rp.FullName {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(job)
}

func (s *Server) postPlan(w http.ResponseWriter, r *http.Request, _ string) {
	rp, ok := s.repo(w, r)
	if !ok {
		return
	}
	plan := r.FormValue("plan")
	if !billing.Valid(plan) {
		http.Error(w, "unknown plan", http.StatusBadRequest)
		return
	}
	rp.Plan = plan
	if err := s.Store.UpsertRepo(r.Context(), rp); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	back(w, r, rp, "saved")
}

// usageCSV is the month's metering statement: ?month=2026-12, default now.
func (s *Server) usageCSV(w http.ResponseWriter, r *http.Request, _ string) {
	month := r.URL.Query().Get("month")
	if month == "" {
		month = s.now().UTC().Format("2006-01")
	}
	if _, err := time.Parse("2006-01", month); err != nil {
		http.Error(w, "month must look like 2026-12", http.StatusBadRequest)
		return
	}
	st, err := billing.Build(r.Context(), s.Store, month, s.TeamPriceCents)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="pledge-usage-`+month+`.csv"`)
	io.WriteString(w, st.CSV())
}
