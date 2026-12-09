# Go

## Sink grep
`exec\.Command|os/exec|sh -c|template\.HTML|text/template|html/template|sql\.(Open|DB)|\.Query\(|\.Exec\(|fmt\.Sprintf\(.*(SELECT|INSERT|UPDATE|DELETE)|InsecureSkipVerify|math/rand|crypto/md5|crypto/sha1|crypto/des|crypto/rc4|http\.ListenAndServe\(|http\.Get\(|http\.Client\{\}|ioutil\.ReadAll|io\.ReadAll|filepath\.Join|http\.ServeFile|http\.Dir|gob\.NewDecoder|yaml\.Unmarshal|unsafe\.|reflect\.|cgo|jwt\.Parse|ParseUnverified|zip\.OpenReader|tar\.NewReader`
## Patterns
- **SQLi** via `fmt.Sprintf` into queries; use `$1`/`?` placeholders; sqlx `NamedExec` OK, `Select(fmt.Sprintf…)` not.
- **Template XSS**: `text/template` for HTML; `template.HTML/JS/URL()` casts of user input bypass escaping.
- **HTTP servers**: `http.ListenAndServe` without `ReadHeaderTimeout/ReadTimeout/WriteTimeout/IdleTimeout` (slowloris), no `http.MaxBytesReader`, default client has **no timeout**, unbounded `io.ReadAll`, redirects followed to internal hosts (SSRF), `CheckRedirect` not set.
- **Path traversal**: `filepath.Join(base, user)` doesn't prevent `..` escapes; clean + `strings.HasPrefix(abs, base+sep)` or `os.Root` (Go 1.24+), `http.ServeFile` with user path, `http.Dir` exposing dotfiles.
- **Concurrency**: data races on shared maps/slices (`go test -race`), goroutine leaks, TOCTOU on balances, missing `context` cancellation, `defer` in loops.
- **Crypto/TLS**: `InsecureSkipVerify:true`, `math/rand` for secrets, hard-coded keys, `MinVersion` unset (set TLS1.2+).
- **JWT**: `ParseUnverified`, missing `WithValidMethods`, `exp` unchecked.
- **Integer/slice**: conversions overflow (gosec G115), unchecked `len` from input in `make([]byte, n)` (memory DoS), `unsafe` misuse.
- **Errors ignored**: `_ = err`, `defer f.Close()` ignoring write errors (A10).
## Tools
`govulncheck ./...` · `gosec -severity medium ./...` · `staticcheck ./...` · `semgrep --config p/golang` · `go vet` · `go test -race ./...` · `CodeQL (go)` · `nancy`/`osv-scanner` · fuzz targets `go test -fuzz` on parsers.
